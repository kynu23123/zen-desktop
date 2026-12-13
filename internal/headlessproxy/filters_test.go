package headlessproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/irbis-sh/zen-desktop/internal/asset"
	"github.com/irbis-sh/zen-desktop/internal/process"
)

func TestHeadlessListsCanBlockWithoutRewritingRequests(t *testing.T) {
	t.Parallel()
	list := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(list, []byte("||example.test/ads.js\n||example.test^$removeparam=keep\nexample.test##.sponsor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := asset.NewCosmeticEngine("asset.example")
	f, err := loadFilter(t.Context(), engine, Options{Lists: []string{list}})
	if err != nil {
		t.Fatal(err)
	}
	allowed := httptest.NewRequest(http.MethodGet, "https://example.test/page?keep=untouched", nil)
	if response, err := f.HandleRequest(allowed, process.Info{}); err != nil || response != nil || allowed.URL.RawQuery != "keep=untouched" {
		t.Fatalf("allowed request = %s, response %v (%v)", allowed.URL, response, err)
	}
	allowed.Header.Set("Sec-Fetch-Dest", "document")
	html := "<html><head></head><body><div class=\"sponsor\">ad</div></body></html>"
	page := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(html))}
	if err := f.HandleResponse(allowed, page, process.Info{}); err != nil {
		t.Fatal(err)
	}
	rendered, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || !strings.Contains(string(rendered), "https://asset.example/cosmetic.css") || strings.Contains(string(rendered), "<script") {
		t.Fatalf("HTML = %q, want injected stylesheet only (%v)", rendered, err)
	}
	ad := httptest.NewRequest(http.MethodGet, "https://example.test/ads.js", nil)
	response, err := f.HandleRequest(ad, process.Info{})
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("ad response = %v, want 403 (%v)", response, err)
	}
}
