package forkbackend

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestConcurrentUpdatesAndRetention(t *testing.T) {
	t.Parallel()
	s := Store{Dir: t.TempDir()}
	now := time.Now().UTC()
	if err := s.Update(now, func(st *State) error { st.Config.RetentionHours = 2; return nil }); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 15 {
		wg.Go(func() {
			if err := s.Update(now, func(st *State) error {
				st.Events = append(st.Events, Event{At: now, Domain: "test.example"}, Event{At: now.Add(-3 * time.Hour), Domain: "stale.example"})
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	st, err := s.Read(now)
	if err != nil || len(st.Events) != 15 {
		t.Fatalf("state has %d observations, want 15: %v", len(st.Events), err)
	}
	if err := s.Update(now, func(st *State) error { st.Config.RetentionHours = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	st, err = s.Read(now)
	if err != nil || len(st.Events) != 0 {
		t.Fatalf("disabled history has %d observations, want 0: %v", len(st.Events), err)
	}
}

func TestUnsupportedStateNeverOverwritten(t *testing.T) {
	t.Parallel()
	s := Store{Dir: t.TempDir()}
	path := filepath.Join(s.Dir, "state-v1.json")
	if err := os.WriteFile(path, []byte(`{"version":42}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(time.Now(), func(*State) error { return nil }); err == nil {
		t.Fatal("updated unsupported state")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != `{"version":42}` {
		t.Fatalf("state contents changed: %q (%v)", data, err)
	}
}

func TestRulePrecedenceAndRepairLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	st := State{Rules: []Rule{
		{ID: "broad", Action: "block", Domain: "example", Subdomains: true},
		{ID: "site", Action: "allow", Domain: "test.example", Subdomains: true},
		{ID: "app", Action: "block", Domain: "test.example", App: "browser.exe", Subdomains: true},
	}}
	tests := []struct{ name, domain, app, want string }{
		{"unknown app", "test.example", "", "site"},
		{"specific app", "cdn.test.example", "browser.exe", "app"},
		{"label boundary", "notexample", "", ""},
	}
	for _, tt := range tests {
		if got := st.Decide(tt.domain, tt.app, now).RuleID; got != tt.want {
			t.Errorf("%s: rule %q, want %q", tt.name, got, tt.want)
		}
	}
	st.Events = []Event{{At: now, Source: "dns", Domain: "cdn.test.example", App: "browser.exe", Outcome: "blocked", RuleID: "app"}}
	repair, err := st.ScanRepair("cdn.test.example", "browser.exe", now)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Decide(repair.Domain, repair.App, now).Action; got != "block" {
		t.Fatalf("pending repair verdict = %q, want block", got)
	}
	repair, err = st.ApproveRepair(repair.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Decide(repair.Domain, repair.App, now); got.Action != "allow" || got.RuleID != repair.ID {
		t.Fatalf("approved verdict = %+v, want approved allow", got)
	}
	for _, d := range []Decision{st.Decide("other.test.example", repair.App, now), st.Decide(repair.Domain, repair.App, repair.Expires)} {
		if d.Action != "block" {
			t.Fatalf("out-of-scope or expired verdict = %+v, want block", d)
		}
	}
	if err := st.Rollback(repair.ID); err != nil {
		t.Fatal(err)
	}
	if got := st.Decide(repair.Domain, repair.App, now).Action; got != "block" {
		t.Fatalf("rolled-back verdict = %s, want block", got)
	}
}

func TestAnalyticsDistinguishEvidenceAndUnknownBytes(t *testing.T) {
	t.Parallel()
	n := uint64(120)
	events := []Event{{App: "app.exe", Domain: "x.tracker.example", Source: "dns", Outcome: "blocked"},
		{App: "app.exe", Domain: "x.tracker.example", Outcome: "forwarded", Source: "dns", ActualBytes: &n},
		{App: "app.exe", Domain: "unknown.example", Outcome: "blocked"},
		{Domain: "tracker.example", Outcome: "blocked"}}
	scores, err := Scores(events, []Tracker{{Domain: "tracker.example", Organization: "Fixture", Category: "analytics", Source: "fixture"}})
	if err != nil || len(scores) != 2 || scores[0].Score != nil || scores[1].Score == nil || *scores[1].Score != 90 || scores[1].UnclassifiedDomains != 1 {
		t.Fatalf("scores = %+v, want attributed score of 90 and separate unknown app: %v", scores, err)
	}
	rows := Bandwidth(events)
	if rows[1].ActualBytes != nil || rows[2].ActualBytes == nil || *rows[2].ActualBytes != 120 || rows[2].EstimatedBlockedBytes != nil || rows[2].BlockedQueries != 1 {
		t.Fatalf("unexpected bandwidth rows: %+v", rows)
	}
	ip := netip.MustParseAddr("203.0.113.16")
	records := []HostingRecord{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 1, Source: "fixture"},
		{Prefix: netip.MustParsePrefix("203.0.113.0/25"), ASN: 2, Source: "fixture"}}
	if got := InferHosting(ip, records); got == nil || got.ASN != 2 {
		t.Fatalf("hosting match = %+v, want more specific prefix", got)
	}
}

func TestTelemetryJournalAndRestore(t *testing.T) {
	t.Parallel()
	s := Store{Dir: t.TempDir()}
	now := time.Now().UTC()
	policy := &fakePolicy{fail: true}
	preview, err := PreviewTelemetry(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyTelemetry(now, policy, "wrong"); err == nil {
		t.Fatal("accepted mismatched approval")
	}
	if err := s.ApplyTelemetry(now, policy, preview.Approval); err == nil {
		t.Fatal("ignored write error")
	}
	st, err := s.Read(now)
	if err != nil || st.Telemetry == nil || st.Telemetry.Previous.Present {
		t.Fatalf("missing pre-write snapshot: %+v (%v)", st.Telemetry, err)
	}
	policy.fail = false
	if err := s.ApplyTelemetry(now, policy, preview.Approval); err != nil || policy.value != privatePolicyValue() {
		t.Fatalf("apply retry = %+v, want DWORD 1: %v", policy.value, err)
	}
	policy.value = PolicyValue{Present: true, DWORD: 0}
	if err := s.RestoreTelemetry(now, policy, preview.Approval); err == nil {
		t.Fatal("overwrote an external change")
	}
	policy.value = privatePolicyValue()
	if err := s.RestoreTelemetry(now, policy, preview.Approval); err != nil || policy.value.Present {
		t.Fatalf("restore = %+v, want absent: %v", policy.value, err)
	}
}

func TestAssistantFallsBackWithoutMutatingDecision(t *testing.T) {
	t.Parallel()
	decision := Decision{Action: "block", Reason: "matched local rule", RuleID: "test"}
	response := Assistant(t.Context(), "tracker.example", "", decision, noModel{})
	if response.Decision != decision || response.Mode != "deterministic_offline" || response.ModelStatus == "" {
		t.Fatalf("assistant response = %+v, want deterministic response with original decision", response)
	}
}

type fakePolicy struct {
	value PolicyValue
	fail  bool
}

func (p *fakePolicy) Read() (PolicyValue, error) { return p.value, nil }
func (p *fakePolicy) Write(v PolicyValue) error {
	if p.fail {
		return errors.New("simulated failure")
	}
	p.value = v
	return nil
}

type noModel struct{}

func (noModel) Summarize(context.Context, string) (string, error) {
	return "", errors.New("simulated offline model failure")
}
