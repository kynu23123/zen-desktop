package headlessproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/asset"
	"github.com/irbis-sh/zen-desktop/internal/filter"
	"github.com/irbis-sh/zen-desktop/internal/networkrules"
	"github.com/irbis-sh/zen-desktop/internal/networkrules/rule"
	"github.com/irbis-sh/zen-desktop/internal/process"
)

const (
	maxListSize = 16 << 20
)

func loadFilter(ctx context.Context, engine *asset.Engine, options Options) (*filter.Filter, error) {
	f, err := filter.NewLocalFilter(networkrules.NewBlocking(), engine, discardEvents{})
	if err != nil {
		return nil, err
	}
	for _, list := range []struct {
		enabled   bool
		name, url string
	}{
		{options.EasyList, "EasyList", "https://easylist.to/easylist/easylist.txt"},
		{options.EasyPrivacy, "EasyPrivacy", "https://easylist.to/easylist/easyprivacy.txt"},
	} {
		if list.enabled {
			if err := fetchList(ctx, f, list.name, list.url); err != nil {
				return nil, err
			}
		}
	}
	for i, path := range options.Lists {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open local filter list: %w", err)
		}
		stat, err := file.Stat()
		if err == nil && (!stat.Mode().IsRegular() || stat.Size() > maxListSize) {
			err = errors.New("filter list must be a regular file no larger than 16 MiB")
		}
		if err != nil {
			file.Close()
			return nil, err
		}
		err = addList(f, file, fmt.Sprintf("local filter list %d", i+1))
		file.Close()
		if err != nil {
			return nil, err
		}
	}
	f.Finalize()
	return f, nil
}

func fetchList(ctx context.Context, f *filter.Filter, name, address string) error {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("filter list redirect refused") }}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s text: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s download returned HTTP %d", name, resp.StatusCode)
	}
	return addList(f, resp.Body, name)
}

func addList(f *filter.Filter, input io.Reader, label string) error {
	data, err := io.ReadAll(io.LimitReader(input, maxListSize+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", label, err)
	}
	if len(data) > maxListSize {
		return fmt.Errorf("%s exceeds the 16 MiB size limit", label)
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if len(bytes.TrimSpace(data)) == 0 || bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("%s must contain text and be no larger than 16 MiB", label)
	}
	if err := f.AddReader(bytes.NewReader(data), label, false); err != nil {
		return fmt.Errorf("parse %s: %w", label, err)
	}
	return nil
}

type discardEvents struct{}

func (discardEvents) OnFilterBlock(string, string, string, []rule.Rule, process.Info)              {}
func (discardEvents) OnFilterRedirect(string, string, string, string, []rule.Rule, process.Info)   {}
func (discardEvents) OnFilterModify(string, string, string, []rule.Rule, process.Info)             {}
func (discardEvents) OnFilterBlockCNAME(string, string, string, string, []rule.Rule, process.Info) {}
