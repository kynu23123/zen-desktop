package forkbackend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompanionRequiresHostOriginAndToken(t *testing.T) {
	t.Parallel()
	const host = "127.0.0.1:8765"
	const origin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const token = "12345678901234567890123456789012"
	s := Store{Dir: t.TempDir()}
	handler := s.companionHandler(host, origin, token, map[string][]string{"test.example": {".sponsor"}})
	tests := []struct {
		name, host, origin, token, body string
		want                            int
	}{
		{"valid", host, origin, token, `{"domain":"test.example"}`, http.StatusOK},
		{"host spoof", "test.example", origin, token, `{"domain":"test.example"}`, http.StatusForbidden},
		{"origin missing", host, "", token, `{"domain":"test.example"}`, http.StatusForbidden},
		{"origin spoof", host, "https://test.example", token, `{"domain":"test.example"}`, http.StatusForbidden},
		{"token mismatch", host, origin, "bad", `{"domain":"test.example"}`, http.StatusUnauthorized},
		{"reject extraneous data", host, origin, token, `{"domain":"test.example","url":"/private"}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "http://"+tt.host+"/v1/site", strings.NewReader(tt.body))
			req.Header.Set("Origin", tt.origin)
			req.Header.Set("Authorization", "Bearer "+tt.token)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != tt.want {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.want)
			}
			if tt.want == http.StatusOK && !strings.Contains(recorder.Body.String(), `".sponsor"`) {
				t.Fatalf("missing selector: %s", recorder.Body)
			}
		})
	}
}
