package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExplicitInspectionPolicyKeepsVerifiedTLSUpstream(t *testing.T) {
	t.Parallel()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer origin.Close()
	dest := origin.Listener.Addr().String()
	proxyAddr := startTestProxy(t, func(p *Proxy) {
		p.inspection = &InspectionPolicy{}
		p.certGenerator = selfSignedCertGenerator{}
		p.requestTransport.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		p.requestTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "example.com:443" {
				t.Errorf("upstream authority = %s, want example.com:443", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, dest)
		}
	})
	status, body := mitmGet(t, proxyAddr, "example.com:443", "example.com")
	if status != http.StatusOK || body != "/" {
		t.Fatalf("proxied response = %d %q, want 200 and /", status, body)
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "elsewhere.example"
	status, _ = mitmDo(t, proxyAddr, "example.com:443", req)
	if status != http.StatusMisdirectedRequest {
		t.Fatalf("different tunnel authority = %d, want 421", status)
	}
}

func TestExplicitInspectionPolicyDoesNotTunnelAfterInvalidClientTrust(t *testing.T) {
	t.Parallel()
	p := newTestProxy(t, nil)
	p.inspection = &InspectionPolicy{}
	p.certGenerator = selfSignedCertGenerator{}
	addr := serveTestProxy(t, p)
	for range 2 {
		conn, _, resp := connectThrough(t, addr, "example.test:443")
		if resp.StatusCode != 200 {
			t.Fatalf("CONNECT status = %d, want 200 before TLS", resp.StatusCode)
		}
		client := tls.Client(conn, &tls.Config{ServerName: "example.test", MinVersion: tls.VersionTLS12})
		err := client.Handshake()
		client.Close()
		if err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("TLS error = %v, want untrusted certificate without tunnel downgrade", err)
		}
	}
}
