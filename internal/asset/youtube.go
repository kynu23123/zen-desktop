package asset

import (
	_ "embed"
	"net/http"
	"strings"
)

const youtubePrerollsPath = "/youtube-prerolls.js"

//go:embed youtube/prerolls.js
var youtubePrerolls []byte

// EnableYouTubePrerolls selects the bundled script before starting the proxy.
// Filter lists cannot provide or replace this script.
func (e *Engine) EnableYouTubePrerolls(host string) {
	e.youtubePrerollsURL = "https://" + host + youtubePrerollsPath
}

func (e *Engine) shouldInjectYouTube(req *http.Request) bool {
	if e.youtubePrerollsURL == "" || req.URL.Scheme != "https" || !youtubePageHost(req.URL.Hostname()) {
		return false
	}
	switch req.URL.Path {
	case "/", "/watch", "/feed/subscriptions", "/feed/trending", "/results", "/playlist":
		return true
	}
	return strings.HasPrefix(req.URL.Path, "/@") || strings.HasPrefix(req.URL.Path, "/channel/")
}

func youtubePageHost(host string) bool {
	return strings.EqualFold(host, "www.youtube.com")
}
