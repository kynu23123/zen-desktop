package mobiledns

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"golang.org/x/net/dns/dnsmessage"
)

func TestHTTPSDNSProfiles(t *testing.T) {
	t.Parallel()
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{13}, 32))
	var forwards atomic.Int32
	h, err := NewHandler(token, Config{
		Version:   1,
		Ads:       []forkbackend.Rule{{Action: "block", Domain: "ads.test", Subdomains: true}},
		Trackers:  []forkbackend.Rule{{Action: "block", Domain: "tracker.test"}},
		Overrides: []forkbackend.Rule{{Action: "allow", Domain: "player.ads.test"}},
	}, resolverFunc(func(_ context.Context, q dnsmessage.Question) (*dnsmessage.Message, error) {
		forwards.Add(1)
		return &dnsmessage.Message{
			Header:    dnsmessage.Header{Response: true, AuthenticData: true},
			Questions: []dnsmessage.Question{q},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 8}},
			}},
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(h)
	defer server.Close()
	for _, tc := range []struct {
		name, profile, host, method string
		code                        dnsmessage.RCode
	}{
		{"ads blocked", "ads", "image.ads.test.", http.MethodPost, dnsmessage.RCodeNameError},
		{"ads allowed on trackers-only", "trackers", "image.ads.test.", http.MethodGet, dnsmessage.RCodeSuccess},
		{"trackers blocked", "trackers", "tracker.test.", http.MethodGet, dnsmessage.RCodeNameError},
		{"combined protects both", "ads-and-trackers", "tracker.test.", http.MethodPost, dnsmessage.RCodeNameError},
		{"specific exception still plays", "ads-and-trackers", "player.ads.test.", http.MethodPost, dnsmessage.RCodeSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := queryWire(t, tc.host)
			target := server.URL + "/dns-query/" + token + "/" + tc.profile
			if tc.method == http.MethodGet {
				target += "?dns=" + base64.RawURLEncoding.EncodeToString(raw)
				raw = nil
			}
			request, err := http.NewRequestWithContext(t.Context(), tc.method, target, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", dnsType)
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			payload, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			var answer dnsmessage.Message
			if err := answer.Unpack(payload); err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != dnsType ||
				response.Header.Get("Cache-Control") != "private, no-store" || answer.RCode != tc.code ||
				answer.ID != 419 || !answer.Response || answer.AuthenticData {
				t.Fatalf("HTTP %d and DNS %+v, want HTTP 200 and DNS %v", response.StatusCode, answer.Header, tc.code)
			}
			if tc.code == dnsmessage.RCodeSuccess && len(answer.Answers) != 1 {
				t.Fatalf("DNS answers = %d, want 1", len(answer.Answers))
			}
		})
	}
	if n := forwards.Load(); n != 2 {
		t.Fatalf("forwarded %d questions, want 2", n)
	}
}

func TestRestrictedDNSRequests(t *testing.T) {
	t.Parallel()
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{31}, 32))
	h, err := NewHandler(token, Config{Version: 1}, resolverFunc(func(context.Context, dnsmessage.Question) (*dnsmessage.Message, error) {
		t.Error("invalid request reached upstream")
		return nil, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	path := "/dns-query/" + token + "/ads"
	for _, tc := range []struct {
		name, method, target, contentType, body string
		code                                    int
	}{
		{"bad token", "GET", "/dns-query/wrong/ads", "", "", 404},
		{"unknown profile", "GET", "/dns-query/" + token + "/unknown", "", "", 404},
		{"wrong method", "PUT", path, "", "", 405},
		{"duplicate query", "GET", path + "?dns=AAA&dns=AAA", "", "", 400},
		{"invalid wire", "POST", path, dnsType, "not DNS", 400},
		{"wrong type", "POST", path, "application/json", "{}", 415},
		{"large request", "POST", path, dnsType, strings.Repeat("x", maxQuery+1), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if out.Code != tc.code {
				t.Fatalf("status = %d, want %d", out.Code, tc.code)
			}
		})
	}
}

type resolverFunc func(context.Context, dnsmessage.Question) (*dnsmessage.Message, error)

func (f resolverFunc) Query(ctx context.Context, q dnsmessage.Question) (*dnsmessage.Message, error) {
	return f(ctx, q)
}

func queryWire(t *testing.T, name string) []byte {
	t.Helper()
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 419, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
