package selfupdate

import "testing"

func TestForkDoesNotConstructUpstreamUpdater(t *testing.T) {
	t.Parallel()
	if !Disabled() {
		t.Fatal("upstream updater is enabled in the fork")
	}
	if updater, err := NewSelfUpdater(nil, nil); updater != nil || err != nil {
		t.Fatalf("updater = %v, %v, want nil, nil", updater, err)
	}
}
