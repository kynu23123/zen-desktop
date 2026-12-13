package headlessproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/constants"
)

func TestLoopbackProxyFiltersHTTPAndHTTPSWithSessionTrust(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	caFile := filepath.Join(dir, "session.cer")
	list := filepath.Join(dir, "rules.txt")
	rules := "||example.test/sponsored.js\n" +
		"example.test##.sponsor\n" +
		"example.test#%#someJavaScript()\n" +
		"||example.test^$removeheader=Referer\n"
	if err := os.WriteFile(list, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan Status, 1)
	stopped := make(chan error, 1)
	go func() {
		stopped <- Serve(ctx, Options{Consent: true, PublicCAPath: caFile, Lists: []string{list}}, func(s Status) error { ready <- s; return nil })
	}()
	var status Status
	select {
	case status = <-ready:
	case err := <-stopped:
		t.Fatalf("proxy start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("proxy readiness timeout")
	}
	public, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) || strings.Contains(string(public), "PRIVATE KEY") ||
		len(status.CertificateSHA256) != 64 || len(status.WindowsCertificateThumbprint) != 40 {
		t.Fatalf("public certificate output is invalid: %+v", status)
	}
	direct := &http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}
	pac, err := direct.Get(status.PAC)
	if err != nil {
		t.Fatal(err)
	}
	pacBytes, err := io.ReadAll(pac.Body)
	pac.Body.Close()
	if err != nil || pac.StatusCode != http.StatusOK || !strings.Contains(string(pacBytes), "accounts.google.com") ||
		!strings.Contains(string(pacBytes), "PROXY "+status.Proxy) || strings.Contains(string(pacBytes), "; DIRECT") {
		t.Fatalf("PAC response = %d %s (%v)", pac.StatusCode, pacBytes, err)
	}
	proxyURL, err := url.Parse("http://" + status.Proxy)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	for _, scheme := range []string{"http", "https"} {
		response, err := client.Get(scheme + "://example.test/sponsored.js")
		if err != nil {
			t.Fatalf("%s block: %v", scheme, err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", scheme, response.StatusCode)
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+constants.LocalEndpointHost+"/cosmetic.css", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Referer", "https://example.test/")
	css, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	cssBody, err := io.ReadAll(css.Body)
	css.Body.Close()
	if err != nil || css.StatusCode != http.StatusOK || !strings.Contains(string(cssBody), ".sponsor") {
		t.Fatalf("style response = %d %s (%v)", css.StatusCode, cssBody, err)
	}
	request.URL.Path = "/jsrule.js"
	scripts, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	scripts.Body.Close()
	if scripts.StatusCode != http.StatusNotFound {
		t.Fatalf("script injection endpoint = %d, want disabled", scripts.StatusCode)
	}
	transport.CloseIdleConnections()
	cancel()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("stop proxy: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not stop")
	}
}

func TestProxyRequiresConsentAndPreservesExistingCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ca := filepath.Join(dir, "existing.cer")
	if err := os.WriteFile(ca, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Serve(t.Context(), Options{PublicCAPath: ca}, func(Status) error { t.Error("proxy started"); return nil }); err == nil {
		t.Fatal("missing consent was accepted")
	}
	if err := writePublicCA(ca, []byte("new certificate")); err == nil {
		t.Fatal("existing certificate was replaced")
	}
	got, err := os.ReadFile(ca)
	if err != nil || string(got) != "existing" {
		t.Fatalf("existing certificate = %q (%v)", got, err)
	}
}

func TestProtectedDomainMatching(t *testing.T) {
	t.Parallel()
	exclusions := []string{"accounts.google.com"}
	tests := []struct {
		host string
		want bool
	}{
		{"ACCOUNTS.GOOGLE.COM.", true}, {"auth.accounts.google.com", true}, {"notaccounts.google.com", false},
		{"accounts.google.com.example.org", false}, {"printer.local", true}, {"192.0.2.1", true}, {"example.test", false},
	}
	for _, tt := range tests {
		if got := bypassHost(tt.host, exclusions); got != tt.want {
			t.Errorf("bypassHost(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}
