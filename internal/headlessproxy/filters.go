package headlessproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/filterliststore"
	"github.com/irbis-sh/zen-desktop/internal/zenruntime"
)

const maxListSize = 16 << 20

func loadFilter(ctx context.Context, options Options) (zenruntime.FilterBuild, error) {
	build := zenruntime.FilterOptions{Restricted: options.Profile == nil, CacheOnly: options.CacheOnly, YouTubePrerolls: options.YouTubePrerolls}
	if options.Profile != nil {
		build.Lists = append(build.Lists, options.Profile.GetFilterLists()...)
		build.Rules = options.Profile.GetRules()
	}
	for _, extra := range []struct {
		enabled   bool
		name, url string
	}{
		{options.EasyList, "EasyList", "https://easylist.to/easylist/easylist.txt"},
		{options.EasyPrivacy, "EasyPrivacy", "https://easylist.to/easylist/easyprivacy.txt"},
	} {
		if !extra.enabled {
			continue
		}
		found := false
		for i, l := range build.Lists {
			if l.URL == extra.url {
				build.Lists[i].Enabled = true
				found = true
			}
		}
		if !found {
			build.Lists = append(build.Lists, config.FilterList{Name: extra.name, URL: extra.url, Enabled: true})
		}
	}
	for i, path := range options.Lists {
		list, err := loadLocalList(path)
		if err != nil {
			return zenruntime.FilterBuild{}, fmt.Errorf("load local filter list %d: %w", i+1, err)
		}
		build.LocalLists = append(build.LocalLists, zenruntime.LocalList{Name: fmt.Sprintf("local filter list %d", i+1), Rules: list})
	}
	cache := options.CachePath
	if cache == "" {
		cache = filepath.Join(filepath.Dir(options.PublicCAPath), "zen-list-cache")
	}
	store, err := filterliststore.New(cache)
	if err != nil {
		return zenruntime.FilterBuild{}, fmt.Errorf("open Zen filter cache: %w", err)
	}
	return zenruntime.BuildFilter(ctx, store, nil, build)
}

func loadLocalList(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > maxListSize {
		return nil, errors.New("filter list must be a regular file no larger than 16 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxListSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxListSize {
		return nil, errors.New("filter list exceeds 16 MiB")
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if len(bytes.TrimSpace(data)) == 0 || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("filter list must contain text")
	}
	return data, nil
}
