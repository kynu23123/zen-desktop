package asset

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestYouTubeScriptRequiresOptInAndMatchingHTTPSHost(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, url     string
		enabled, want bool
	}{
		{"not enabled", "https://www.youtube.com/watch?v=fixture", false, false},
		{"watch page", "https://www.youtube.com/watch?v=fixture", true, true},
		{"spa entry page", "https://www.youtube.com/", true, true},
		{"other site", "https://example.com/watch?v=fixture", true, false},
		{"other youtube host", "https://accounts.youtube.com/watch", true, false},
		{"plain http", "http://www.youtube.com/watch?v=fixture", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := NewCosmeticEngine("asset.example")
			if tt.enabled {
				e.EnableYouTubePrerolls("asset.example")
			}
			req := httptest.NewRequest(http.MethodGet, tt.url, nil)
			res := &http.Response{Header: http.Header{"Content-Security-Policy": {"default-src 'none'; script-src 'self'"}},
				Body: io.NopCloser(strings.NewReader("<html><head></head><body>fixture</body></html>"))}
			if err := e.Inject(req, res); err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Contains(string(body), "https://asset.example"+youtubePrerollsPath)
			if got != tt.want {
				t.Fatalf("injected = %v, want %v", got, tt.want)
			}
			if !tt.want && res.Header.Get("Content-Security-Policy") != "default-src 'none'; script-src 'self'" {
				t.Fatal("unrelated content security policy changed")
			}
		})
	}
}

func TestBundledScriptAssetIsScopedToYouTube(t *testing.T) {
	t.Parallel()
	e := NewCosmeticEngine("asset.example")
	e.EnableYouTubePrerolls("asset.example")
	handler := NewHandler(e)
	for referer, want := range map[string]int{
		"https://www.youtube.com/": 200, "http://www.youtube.com/": 404,
		"https://www.youtube.com.example.test/": 404, "https://example.com/": 404,
	} {
		req := httptest.NewRequest(http.MethodGet, "https://asset.example"+youtubePrerollsPath, nil)
		req.Header.Set("Referer", referer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("script for %q = %d, want %d", referer, w.Code, want)
		}
	}
}
