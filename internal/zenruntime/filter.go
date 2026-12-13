// Package zenruntime provides the filtering and DNS components shared by Zen entry points.
package zenruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/asset"
	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/constants"
	"github.com/irbis-sh/zen-desktop/internal/filter"
	"github.com/irbis-sh/zen-desktop/internal/filter/whitelistserver"
	"github.com/irbis-sh/zen-desktop/internal/filterliststore"
	"github.com/irbis-sh/zen-desktop/internal/networkrules"
	"github.com/irbis-sh/zen-desktop/internal/networkrules/rule"
	"github.com/irbis-sh/zen-desktop/internal/process"
)

const myRulesFilterName = "My rules"

// filterBuildTimeout bounds the network phase of the build: once it expires,
// remaining passes are forced to cache-only. It is not a hard ceiling on the
// loop - cache-only work never consults the context and a pass that is
// already parsing runs to quiescence - so the build can overrun it by parse
// CPU (seconds), never by network waits, which on a blackholed network could
// otherwise stack up to minutes. It is not what bounds a stop: StopProxy
// aborts the build instead of waiting the deadline out (see ErrBuildAborted).
const filterBuildTimeout = 90 * time.Second

// ErrBuildAborted is the cancellation cause StopProxy sets to abandon an
// in-flight build. It means "the user asked to stop, unwind" and makes
// runBuildPasses return, unlike deadline expiry, which means "degrade to
// cache-only and finish".
var ErrBuildAborted = errors.New("build aborted")

// passModes ladders successive build passes away from the network: a pass
// that saw a truncated stream retries under the next mode, and the final
// pass reads only from cache, where mid-parse breaks are all but impossible
// (cache serves are read into memory up front).
var passModes = []filterliststore.FetchMode{
	filterliststore.ModeDefault,
	filterliststore.ModePreferCache,
	filterliststore.ModeCacheOnly,
}

// FilterOptions composes a complete Zen profile and optional supplemental lists.
type FilterOptions struct {
	Lists           []config.FilterList
	Rules           []string
	LocalLists      []LocalList
	Restricted      bool
	CacheOnly       bool
	YouTubePrerolls bool
}

type LocalList struct {
	Name  string
	Rules []byte
}

type FilterBuild struct {
	Filter    *filter.Filter
	Whitelist *whitelistserver.Server
	Assets    *asset.Engine
	Outcome   filter.Outcome
}

// BuildFilter loads and finalizes the same ruleset for the desktop and terminal.
func BuildFilter(ctx context.Context, store *filterliststore.FilterListStore, observer filter.ActionObserver, options FilterOptions) (FilterBuild, error) {
	ctx, cancel := context.WithTimeout(ctx, filterBuildTimeout)
	defer cancel()
	aborted := func() bool {
		return errors.Is(context.Cause(ctx), ErrBuildAborted) || errors.Is(context.Cause(ctx), context.Canceled)
	}
	if observer == nil {
		observer = discardFilterEvents{}
	}
	var result FilterBuild
	err := runBuildPasses(ctx, aborted, func(ctx context.Context, mode filterliststore.FetchMode) (filter.Outcome, error) {
		if options.CacheOnly {
			mode = filterliststore.ModeCacheOnly
		}
		rules := networkrules.New()
		var engine *asset.Engine
		var err error
		if options.Restricted {
			rules = networkrules.NewBlocking()
			engine = asset.NewCosmeticEngine(constants.LocalEndpointHost)
		} else {
			engine, err = asset.NewEngine(constants.LocalEndpointHost)
			if err != nil {
				return filter.Outcome{}, fmt.Errorf("create asset injector: %w", err)
			}
		}
		if options.YouTubePrerolls {
			engine.EnableYouTubePrerolls(constants.LocalEndpointHost)
		}
		allow := whitelistserver.New()
		f, err := filter.NewFilter(rules, engine, store, observer, allow)
		if err != nil {
			return filter.Outcome{}, fmt.Errorf("create filter: %w", err)
		}
		outcome := populateFilter(ctx, f, mode, options)
		for _, list := range options.LocalLists {
			if err := f.AddReader(bytes.NewReader(list.Rules), list.Name, false); err != nil {
				return filter.Outcome{}, fmt.Errorf("read %s: %w", list.Name, err)
			}
		}
		result = FilterBuild{Filter: f, Whitelist: allow, Assets: engine, Outcome: outcome}
		return outcome, nil
	}, options.CacheOnly)
	if err != nil {
		return FilterBuild{}, err
	}
	result.Filter.Finalize()
	return result, nil
}

type discardFilterEvents struct{}

func (discardFilterEvents) OnFilterBlock(string, string, string, []rule.Rule, process.Info) {}
func (discardFilterEvents) OnFilterRedirect(string, string, string, string, []rule.Rule, process.Info) {
}
func (discardFilterEvents) OnFilterModify(string, string, string, []rule.Rule, process.Info) {}
func (discardFilterEvents) OnFilterBlockCNAME(string, string, string, string, []rule.Rule, process.Info) {
}

// runBuildPasses drives buildPass down the passModes ladder until a pass is
// accepted or the cap is hit, and stops early on a construction error or an
// abort.
//
// A stream that breaks mid-body leaves partially parsed rules behind -
// including a possible trailing fragment applied as a rule - so a truncated
// pass is not patched: its whole structure is discarded and rebuilt in the
// next pass, mostly from the copies the previous pass promoted to cache.
// Failed lists don't trigger a rebuild: refetching cannot help a list with
// no network and no cache, so they are skipped (populateFilter logs each). The
// exception is lists the build deadline cut off - they fail before their
// cached copies are consulted, so one extra cache-only pass recovers them.
func runBuildPasses(ctx context.Context, aborted func() bool, buildPass func(ctx context.Context, mode filterliststore.FetchMode) (filter.Outcome, error), cacheOnly ...bool) error {
	modes := passModes
	if len(cacheOnly) > 0 && cacheOnly[0] {
		modes = passModes[len(passModes)-1:]
	}
	for pass, mode := range modes {
		if aborted() {
			return ErrBuildAborted
		}
		if ctx.Err() != nil {
			// The deadline is spent: degrade straight to cache-only, which
			// never touches the network or consults the context.
			mode = filterliststore.ModeCacheOnly
		}

		outcome, err := buildPass(ctx, mode)
		// Checked before err on purpose: a construction failure that
		// coincides with an abort is still a deliberate stop, not a start
		// error. And a mid-pass abort must not start a rebuild pass or
		// accept this one either: StopProxy is already waiting on proxyMu
		// and would immediately tear down whatever StartProxy went on to
		// start.
		if aborted() {
			return ErrBuildAborted
		}
		if err != nil {
			return err
		}
		// A Failed list normally has neither network nor cache. When the
		// deadline expired mid-pass, however, Failed can also mean the list
		// was cut off before reaching its cached copy: Get refuses to dress
		// caller cancellation up as a stale serve, so the recovery has to
		// happen here, in the pass forced to cache-only above.
		deadlineCutOff := outcome.Failed && ctx.Err() != nil && mode != filterliststore.ModeCacheOnly
		if !outcome.Truncated && !deadlineCutOff {
			return nil
		}
		if pass == len(modes)-1 {
			// Unreachable if the store honours its contract: cache-only
			// serves are read into memory up front, so a disk failure
			// surfaces as Failed, not Truncated. Kept as insurance; serve
			// what parsed.
			log.Printf("filter lists still truncated after %d passes, continuing with incomplete rules", len(modes))
			return nil
		}
		if outcome.Truncated {
			log.Printf("truncated filter list detected on pass %d, rebuilding", pass+1)
		} else {
			log.Printf("build deadline expired before every filter list was served on pass %d, rebuilding from cache", pass+1)
		}
	}
	return nil
}

// populateFilter fills f with every enabled filter list plus the user's own
// rules, and reports the merged outcome across all lists. It returns after
// every list has been fetched and parsed. f is left unfinalized: compacting
// a structure that a truncated outcome is about to discard would be wasted
// work, so buildFilter finalizes the accepted pass only.
func populateFilter(ctx context.Context, f *filter.Filter, mode filterliststore.FetchMode, options FilterOptions) filter.Outcome {
	var outcome filter.Outcome
	var outcomeMu sync.Mutex

	var wg sync.WaitGroup
	for _, filterList := range options.Lists {
		if !filterList.Enabled {
			continue
		}
		wg.Go(func() {
			res := f.AddURL(ctx, filterList.URL, filterList.Name, filterList.Trusted, mode)
			if res.Err != nil {
				// The flags matter: a truncated or partially failed list still
				// contributed most of its rules, unlike one that failed outright.
				log.Printf("filter list %q: truncated=%v failed=%v stale=%v: %v",
					filterList.URL, res.Truncated, res.Failed, res.ServedStale, res.Err)
			}
			outcomeMu.Lock()
			outcome = outcome.Merge(res)
			outcomeMu.Unlock()
		})
	}

	wg.Go(func() {
		myRules := options.Rules
		reader := strings.NewReader(strings.Join(myRules, "\n"))
		if err := f.AddReader(reader, myRulesFilterName, true); err != nil {
			outcomeMu.Lock()
			outcome = outcome.Merge(filter.Outcome{Failed: true, Err: err})
			outcomeMu.Unlock()
			log.Printf("failed to add my rules to filter: %v", err)
		}
	})

	wg.Wait()

	return outcome
}
