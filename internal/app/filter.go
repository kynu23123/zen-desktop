package app

import (
	"context"

	"github.com/irbis-sh/zen-desktop/internal/zenruntime"
)

var errBuildAborted = zenruntime.ErrBuildAborted

func (a *App) buildFilter() (zenruntime.FilterBuild, error) {
	ctx, abort := context.WithCancelCause(context.Background())
	defer abort(nil)
	a.setBuildAbort(abort)
	defer a.setBuildAbort(nil)
	return zenruntime.BuildFilter(ctx, a.filterListStore, a.frontendEvents, zenruntime.FilterOptions{
		Lists: a.config.GetFilterLists(), Rules: a.config.GetRules(),
		YouTubePrerolls: a.config.GetBackend().YouTubePrerolls,
	})
}
