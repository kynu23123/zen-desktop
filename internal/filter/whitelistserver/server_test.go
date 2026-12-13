package whitelistserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestApprovalIsBoundToOneDestinationAndExpires(t *testing.T) {
	s := New()
	s.port = 8171
	dest, _ := url.Parse("https://EXAMPLE.test:443/path?a=1")
	other, _ := url.Parse("https://example.test/path?a=2")
	retry, _ := url.Parse("https://example.test/path?a=1")
	token := s.Issue(dest)
	post := func(method, host, token string, u *url.URL) int {
		form := url.Values{"token": {token}, "returnTo": {u.String()}}
		r := httptest.NewRequest(method, "http://"+host+"/allow-rule", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.handleAllow(w, r)
		return w.Code
	}
	const local = "127.0.0.1:8171"
	if post(http.MethodGet, local, token, dest) != http.StatusMethodNotAllowed ||
		post(http.MethodPost, "example.test", token, dest) != http.StatusForbidden ||
		post(http.MethodPost, local, token, other) != http.StatusForbidden ||
		post(http.MethodPost, local, "", dest) != http.StatusForbidden {
		t.Fatal("an invalid grant was accepted")
	}
	if post(http.MethodPost, local, token, dest) != http.StatusSeeOther {
		t.Fatal("valid grant was denied")
	}
	if s.Consume(other) || !s.Consume(retry) || s.Consume(retry) || post(http.MethodPost, local, token, dest) != http.StatusForbidden {
		t.Fatal("the grant was not confined to one use of the exact destination")
	}
	token = s.Issue(dest)
	entry := s.pending[token]
	entry.expires = time.Now().Add(-time.Second)
	s.pending[token] = entry
	if post(http.MethodPost, local, token, dest) != http.StatusForbidden {
		t.Fatal("expired grant accepted")
	}
}
