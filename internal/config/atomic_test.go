package config

import (
	"strings"
	"testing"
)

func TestProfileEditDoesNotOverwriteAnotherProcess(t *testing.T) {
	original := ConfigDir
	ConfigDir = t.TempDir()
	t.Cleanup(func() { ConfigDir = original })

	first, err := New()
	if err != nil {
		t.Fatal(err)
	}
	stale, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SetPort(8081); err != nil {
		t.Fatal(err)
	}
	if err := stale.SetDNSServer(DNSServerQuad9); err == nil || !strings.Contains(err.Error(), "changed in another process") {
		t.Fatalf("stale edit returned %v", err)
	}
	fresh, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if fresh.GetPort() != 8081 || fresh.GetDNS().Server == DNSServerQuad9 {
		t.Fatalf("unexpected persisted settings: port %d, DNS %s", fresh.GetPort(), fresh.GetDNS().Server)
	}
}
