package privacyproxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/filterliststore"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"github.com/irbis-sh/zen-desktop/internal/process"
	"github.com/irbis-sh/zen-desktop/internal/proxy"
	"github.com/irbis-sh/zen-desktop/internal/zenruntime"
)

func TestProxyPolicyRecordsLocalBlockAndRecoversOnlyItsOwnRule(t *testing.T) {
	t.Parallel()
	store := forkbackend.Store{Dir: t.TempDir()}
	now := time.Now().UTC()
	configured, err := forkbackend.NewRule("block", "site.example", "browser.exe", false)
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(now, func(st *forkbackend.State) error {
		st.Config.RetentionHours = 1
		configured, err = st.AddRule(configured)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	lists, err := filterliststore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	built, err := zenruntime.BuildFilter(t.Context(), lists, nil, zenruntime.FilterOptions{Restricted: true})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := New(built.Filter, &store, true)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://site.example/account", nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-User", "?1")
	browser := process.Info{PID: 12, ExecutablePath: filepath.Join("test", "browser.exe")}
	if response, err := policy.HandleRequest(req, browser); err != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("per-app request result = %v (%v), want block", response, err)
	} else {
		response.Body.Close()
	}
	if response, err := policy.HandleRequest(req, process.Info{}); err != nil || response != nil {
		t.Fatalf("unattributed request result = %v (%v), want no app block", response, err)
	}
	policy.refresh()
	var repair forkbackend.Repair
	if err := store.Update(time.Now().UTC(), func(st *forkbackend.State) error {
		matches := st.ScanRecentRepairs(time.Now().UTC())
		if len(matches) != 1 || matches[0].App != "browser.exe" || matches[0].BlockRuleID != configured.ID {
			t.Fatalf("automatic proposals = %+v, want one attributed candidate", matches)
		}
		repair, err = st.ApproveRepair(matches[0].ID, time.Now().UTC())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	policy.refresh()
	if response, err := policy.HandleRequest(req, browser); err != nil || response != nil {
		t.Fatalf("approved request result = %v (%v), want no local block", response, err)
	}
	policy.Observe(proxy.ResponseObservation{Host: "site.example", Process: browser, Peer: netip.MustParseAddrPort("192.0.2.9:443"), BodyBytes: 128})
	policy.refresh()
	state, err := store.Read(time.Now().UTC())
	if err != nil || len(state.Events) != 2 || state.Events[1].Peer == nil || *state.Events[1].Peer != netip.MustParseAddrPort("192.0.2.9:443") {
		t.Fatalf("proxy evidence = %+v (%v), want two events and an upstream peer", state.Events, err)
	}
	rows := forkbackend.Bandwidth(state.Events)
	if len(rows) != 1 || rows[0].ProxyResponseBodyBytes == nil || *rows[0].ProxyResponseBodyBytes != 128 ||
		rows[0].ActualBytes != nil || rows[0].BlockedProxyRequests != 1 {
		t.Fatalf("proxy bandwidth = %+v, want 128 measured proxy bytes, one block, and no DNS bytes", rows)
	}
	if err := store.Update(time.Now().UTC(), func(st *forkbackend.State) error { return st.Rollback(repair.ID) }); err != nil {
		t.Fatal(err)
	}
	policy.refresh()
	if response, err := policy.HandleRequest(req, browser); err != nil || response == nil {
		t.Fatalf("rolled-back repair = %v (%v), want block", response, err)
	} else {
		response.Body.Close()
	}
}
