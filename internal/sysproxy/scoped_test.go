package sysproxy

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestScopedPACRestore(t *testing.T) {
	const ours = "http://127.0.0.1:8079/proxy.pac?v=487"
	const existing = "https://proxy.example/config.pac"
	current, present, manual := "", false, false
	fail := false
	p := scopedPAC{
		journal: filepath.Join(t.TempDir(), "terminal-pac"),
		read:    func() (string, bool, bool, error) { return current, present, manual, nil },
		write: func(next string) error {
			current = next
			present = next != ""
			if fail {
				return errors.New("write reported a failure after updating")
			}
			return nil
		},
	}
	for _, prior := range []struct {
		value   string
		present bool
		manual  bool
	}{{existing, true, false}, {"", true, false}, {"", false, true}} {
		current, present, manual = prior.value, prior.present, prior.manual
		if err := p.set(ours); err == nil || current != prior.value {
			t.Fatalf("replaced pre-existing system settings: %q, %v", current, err)
		}
	}
	current, present, manual = "", false, false
	fail = true
	if err := p.set(ours); err == nil {
		t.Fatal("expected a partial failure")
	}
	status, err := p.status()
	if err != nil || !status.RestorePending || status.ZenPAC != ours || current != ours {
		t.Fatalf("partial change has no recovery: %+v, %v", status, err)
	}
	fail = false
	if err := p.restore(""); err != nil || current != "" {
		t.Fatalf("crash recovery left %q, %v", current, err)
	}
	if err := p.set(ours); err != nil {
		t.Fatal(err)
	}
	current = existing
	present = true
	if err := p.restore(ours); err != nil || current != existing {
		t.Fatalf("restoration changed an external setting: %q, %v", current, err)
	}
	if status, err := p.status(); err != nil || status.RestorePending {
		t.Fatalf("unexpected recovery entry: %+v, %v", status, err)
	}
}
