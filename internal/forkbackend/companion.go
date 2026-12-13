package forkbackend

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var extensionOrigin = regexp.MustCompile(`^chrome-extension://[a-p]{32}$`)
var cosmeticSelector = regexp.MustCompile(`^[.#][A-Za-z_][A-Za-z0-9_-]{0,127}$`)

type CosmeticRule struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector"`
}

func (s Store) ServeCompanion(ctx context.Context, address netip.AddrPort, origin, token string, rules []CosmeticRule, ready func(net.Addr) error) error {
	if address.Addr() != netip.MustParseAddr("127.0.0.1") {
		return errors.New("companion listener must be 127.0.0.1")
	}
	if !extensionOrigin.MatchString(origin) || len(token) < 32 || len(token) > 256 {
		return errors.New("a Chromium extension origin and 32–256 character token are required")
	}
	if len(rules) > 5000 {
		return errors.New("cosmetic rule limit exceeded")
	}
	selectors := make(map[string][]string)
	for _, r := range rules {
		domain, err := Domain(r.Domain)
		if err != nil || !cosmeticSelector.MatchString(r.Selector) {
			return errors.New("cosmetic rules require an exact domain and a simple class or ID selector")
		}
		if len(selectors[domain]) >= 100 {
			return errors.New("cosmetic selector limit for this domain exceeded")
		}
		selectors[domain] = append(selectors[domain], r.Selector)
	}
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(address))
	if err != nil {
		return err
	}
	defer ln.Close()
	srv := &http.Server{Handler: s.companionHandler(ln.Addr().String(), origin, token, selectors),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	if err := ready(ln.Addr()); err != nil {
		return err
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s Store) companionHandler(host, origin, token string, selectors map[string][]string) http.Handler {
	key := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1/site" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") == http.MethodPost {
			w.Header().Set("Access-Control-Allow-Methods", http.MethodPost)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		cred, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		check := sha256.Sum256([]byte(cred))
		if !ok || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(key[:], check[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var request struct {
			Domain string `json:"domain"`
		}
		if err := DecodeJSON(r.Body, 1024, &request); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		domain, err := Domain(request.Domain)
		if err != nil {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		state, err := s.Read(now)
		if err != nil {
			http.Error(w, "policy unavailable", http.StatusServiceUnavailable)
			return
		}
		items := selectors[domain]
		if items == nil {
			items = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Version   int      `json:"version"`
			Decision  Decision `json:"decision"`
			Selectors []string `json:"selectors"`
		}{1, state.Decide(domain, "", now), items})
	})
}
