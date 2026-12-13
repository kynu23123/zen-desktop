package whitelistserver

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const approvalWindow = 2 * time.Minute
const maxApprovals = 256

type approval struct {
	target  [32]byte
	expires time.Time
}

type Server struct {
	httpSrv *http.Server
	port    int
	mu      sync.Mutex
	pending map[string]approval
	allowed map[[32]byte]time.Time
}

func New() *Server {
	return &Server{pending: make(map[string]approval), allowed: make(map[[32]byte]time.Time)}
}

// Issue grants the block page a one-time token for exactly one navigation.
func (s *Server) Issue(u *url.URL) string {
	key, ok := targetKey(u)
	if !ok || s.port == 0 {
		return ""
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	if len(s.pending) >= maxApprovals {
		return ""
	}
	token := rand.Text()
	s.pending[token] = approval{target: key, expires: now.Add(approvalWindow)}
	return token
}

// Consume returns true once for an approved destination.
func (s *Server) Consume(u *url.URL) bool {
	key, ok := targetKey(u)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	expires := s.allowed[key]
	delete(s.allowed, key)
	return time.Now().Before(expires)
}

func (s *Server) handleAllow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Host != net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port)) {
		http.Error(w, "invalid host", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid approval", http.StatusBadRequest)
		return
	}
	token := r.PostForm.Get("token")
	dest, err := url.Parse(r.PostForm.Get("returnTo"))
	if err != nil {
		http.Error(w, "invalid destination", http.StatusBadRequest)
		return
	}
	key, ok := targetKey(dest)
	if !ok || !s.approve(token, key, time.Now()) {
		http.Error(w, "approval expired or invalid", http.StatusForbidden)
		return
	}
	dest.Fragment = ""
	http.Redirect(w, r, dest.String(), http.StatusSeeOther)
}

func (s *Server) approve(token string, key [32]byte, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(now)
	grant, ok := s.pending[token]
	if !ok || grant.target != key || len(s.allowed) >= maxApprovals {
		return false
	}
	delete(s.pending, token)
	s.allowed[key] = now.Add(approvalWindow)
	return true
}

func (s *Server) prune(now time.Time) {
	for token, v := range s.pending {
		if !now.Before(v.expires) {
			delete(s.pending, token)
		}
	}
	for key, expires := range s.allowed {
		if !now.Before(expires) {
			delete(s.allowed, key)
		}
	}
}

func targetKey(u *url.URL) ([32]byte, bool) {
	if u == nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return [32]byte{}, false
	}
	copy := *u
	copy.Fragment = ""
	copy.RawFragment = ""
	copy.Host = strings.ToLower(copy.Host)
	if (copy.Scheme == "https" && copy.Port() == "443") || (copy.Scheme == "http" && copy.Port() == "80") {
		copy.Host = strings.TrimSuffix(copy.Host, ":"+copy.Port())
	}
	if copy.Path == "" {
		copy.Path = "/"
	}
	target := copy.String()
	if len(target) > 4096 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(target)), true
}

func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/allow-rule", s.handleAllow)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	s.port = listener.Addr().(*net.TCPAddr).Port
	s.httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		if err := s.httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("allowlist server: %v", err)
		}
	}()
	return nil
}

func (s *Server) Stop() error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Close()
}

func (s *Server) GetPort() int { return s.port }
