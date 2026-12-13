package privacyproxy

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/fetchmeta"
	"github.com/irbis-sh/zen-desktop/internal/filter"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"github.com/irbis-sh/zen-desktop/internal/process"
	"github.com/irbis-sh/zen-desktop/internal/proxy"
)

type Policy struct {
	filter *filter.Filter
	store  *forkbackend.Store
	state  atomic.Pointer[forkbackend.State]
	events chan forkbackend.Event
}

type requestDecisionKey struct{}

func New(f *filter.Filter, store *forkbackend.Store, record bool) (*Policy, error) {
	p := &Policy{filter: f, store: store}
	if store == nil {
		return p, nil
	}
	state, err := store.Read(time.Now().UTC())
	if err != nil {
		return nil, err
	}
	p.state.Store(&state)
	if record {
		p.events = make(chan forkbackend.Event, 256)
	}
	return p, nil
}

func (p *Policy) Run(ctx context.Context) {
	if p.store == nil {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			p.refresh()
		case <-ctx.Done():
			p.refresh()
			return
		}
	}
}

func (p *Policy) refresh() {
	now := time.Now().UTC()
	var events []forkbackend.Event
	for len(p.events) > 0 && len(events) < cap(p.events) {
		events = append(events, <-p.events)
	}
	if len(events) > 0 {
		_ = p.store.Update(now, func(state *forkbackend.State) error {
			if state.Config.RetentionHours > 0 {
				state.Events = append(state.Events, events...)
				for _, e := range events {
					if e.UserNavigation && e.Outcome == "blocked" && e.RuleID != "" {
						state.ScanRecentRepairs(now)
						break
					}
				}
			}
			return nil
		})
	}
	if state, err := p.store.Read(now); err == nil {
		p.state.Store(&state)
	}
}

func (p *Policy) HandleRequest(req *http.Request, info process.Info) (*http.Response, error) {
	domain, err := forkbackend.Domain(req.URL.Hostname())
	app := appName(info)
	if st := p.state.Load(); st != nil && err == nil {
		decision := st.Decide(domain, app, time.Now().UTC())
		switch {
		case decision.Action == "block":
			p.record(forkbackend.Event{App: app, Domain: domain, Outcome: "blocked", RuleID: decision.RuleID, UserNavigation: fetchmeta.IsUserActivatedNavigation(req)})
			return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}},
				Body: io.NopCloser(strings.NewReader("Blocked by a Zen local rule.\n")), Request: req}, nil
		case decision.RuleID != "" && !decision.Temporary:
			*req = *req.WithContext(context.WithValue(req.Context(), requestDecisionKey{}, true))
			return nil, nil
		}
	}
	response, filterErr := p.filter.HandleRequest(req, info)
	if err == nil && response != nil && (response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusOK) {
		p.record(forkbackend.Event{App: app, Domain: domain, Outcome: "blocked"})
	}
	return response, filterErr
}

func (p *Policy) HandleResponse(req *http.Request, res *http.Response, info process.Info) error {
	if req.Context().Value(requestDecisionKey{}) == true {
		return nil
	}
	return p.filter.HandleResponse(req, res, info)
}

func (p *Policy) HandleCNAMEs(req *http.Request, names func() []string, info process.Info) *http.Response {
	if req.Context().Value(requestDecisionKey{}) == true {
		return nil
	}
	response := p.filter.HandleCNAMEs(req, names, info)
	if domain, err := forkbackend.Domain(req.URL.Hostname()); response != nil && err == nil {
		p.record(forkbackend.Event{App: appName(info), Domain: domain, Outcome: "blocked"})
	}
	return response
}

func (p *Policy) Observe(o proxy.ResponseObservation) {
	domain, err := forkbackend.Domain(o.Host)
	if err != nil {
		return
	}
	event := forkbackend.Event{App: appName(o.Process), Domain: domain, Outcome: "forwarded", ActualBytes: &o.BodyBytes}
	if o.Peer.IsValid() {
		event.Peer = &o.Peer
	}
	p.record(event)
}

func (p *Policy) record(e forkbackend.Event) {
	st := p.state.Load()
	if p.events == nil || st == nil || st.Config.RetentionHours == 0 {
		return
	}
	e.At = time.Now().UTC()
	e.Source = "proxy"
	select {
	case p.events <- e:
	default:
	}
}

func appName(info process.Info) string {
	name := strings.ToLower(filepath.Base(info.ExecutablePath))
	if info.PID == 0 || info.ExecutablePath == "" {
		return ""
	}
	if _, err := forkbackend.NewRule("allow", "app.invalid", name, false); err != nil {
		return ""
	}
	return name
}
