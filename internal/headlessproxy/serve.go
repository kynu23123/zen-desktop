// Package headlessproxy runs Zen's filter without the desktop UI or system configuration writes.
package headlessproxy

import (
	"context"
	"crypto/sha1" // The Windows certificate store uses SHA-1 as a lookup identifier.
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/asset"
	"github.com/irbis-sh/zen-desktop/internal/certgen"
	"github.com/irbis-sh/zen-desktop/internal/constants"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"github.com/irbis-sh/zen-desktop/internal/proxy"
	"github.com/irbis-sh/zen-desktop/internal/sysproxy"
)

type Options struct {
	Port                 uint16
	PublicCAPath         string
	Lists                []string
	EasyList             bool
	EasyPrivacy          bool
	YouTubePrerolls      bool
	AdditionalExclusions []string
	Consent              bool
	StateStore           *forkbackend.Store
	RecordMetadata       bool
}

type Status struct {
	Proxy                        string    `json:"proxy"`
	PAC                          string    `json:"pac"`
	CertificateSHA256            string    `json:"certificate_sha256"`
	WindowsCertificateThumbprint string    `json:"windows_certificate_thumbprint"`
	CertificateExpires           time.Time `json:"certificate_expires"`
	YouTubePrerolls              bool      `json:"youtube_preroll_filter"`
}

func Serve(ctx context.Context, options Options, ready func(Status) error) error {
	if !options.Consent {
		return errors.New("explicit consent to local HTTPS interception is required")
	}
	if options.PublicCAPath == "" {
		return errors.New("a new file path for the session's public certificate is required")
	}
	if len(options.Lists) == 0 && !options.EasyList && !options.EasyPrivacy && !options.YouTubePrerolls {
		return errors.New("select at least one filter or feature")
	}
	if len(options.Lists) > 8 || len(options.AdditionalExclusions) > 128 {
		return errors.New("too many local filter files or excluded domains")
	}
	exclusions := sysproxy.ExcludedHosts()
	for _, value := range options.AdditionalExclusions {
		domain, err := forkbackend.Domain(value)
		if err != nil {
			return fmt.Errorf("invalid excluded domain: %w", err)
		}
		exclusions = append(exclusions, domain)
	}

	engine := asset.NewCosmeticEngine(constants.LocalEndpointHost)
	if options.YouTubePrerolls {
		engine.EnableYouTubePrerolls(constants.LocalEndpointHost)
	}
	filter, err := loadFilter(ctx, engine, options)
	if err != nil {
		return err
	}
	policy, err := newProxyPolicy(filter, options.StateStore, options.RecordMetadata)
	if err != nil {
		return err
	}
	ca, err := generateCA(time.Now())
	if err != nil {
		return err
	}
	generator := certgen.NewFromCA(ca, "Zen Fork")
	inspection := proxy.InspectionPolicy{BypassHost: func(host string) bool { return bypassHost(host, exclusions) }}
	if options.RecordMetadata {
		inspection.Observe = policy.observe
	}
	forward, err := proxy.NewProxy(policy, generator, int(options.Port), nil, constants.LocalEndpointHost, asset.NewHandler(engine), nil, nil, inspection)
	if err != nil {
		return err
	}
	defer forward.Stop()

	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(options.Port))))
	if err != nil {
		return fmt.Errorf("listen on IPv4 loopback: %w", err)
	}
	defer ln.Close()
	if err := writePublicCA(options.PublicCAPath, ca.Cert.Raw); err != nil {
		return err
	}

	addr := ln.Addr().String()
	digest := sha256.Sum256(ca.Cert.Raw)
	thumbprint := sha1.Sum(ca.Cert.Raw) // Only for exact certificate identification and removal.
	ctx, cancel := context.WithDeadline(ctx, ca.Cert.NotAfter)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); policy.run(ctx) }()
	defer func() { cancel(); <-done }()
	srv := &http.Server{Handler: proxyHandler(addr, exclusions, forward), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 64 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	if err := ready(Status{Proxy: addr, PAC: "http://" + addr + "/zen.pac", CertificateSHA256: hex.EncodeToString(digest[:]),
		WindowsCertificateThumbprint: hex.EncodeToString(thumbprint[:]), CertificateExpires: ca.Cert.NotAfter, YouTubePrerolls: options.YouTubePrerolls}); err != nil {
		return err
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("proxy stopped after the session certificate expired")
		}
		return nil
	}
	return err
}

func proxyHandler(addr string, exclusions []string, forward http.Handler) http.Handler {
	pac := renderPAC(addr, exclusions)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Host == addr && r.URL.Path == "/zen.pac" && !r.URL.IsAbs() && r.URL.RawQuery == "" {
			w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(pac)
			return
		}
		if r.Method == http.MethodConnect {
			host, port, err := net.SplitHostPort(r.Host)
			if err != nil || !validHost(host) || !validPort(port) || r.URL.Host != r.Host || r.Host == addr {
				http.Error(w, "invalid CONNECT destination", http.StatusBadRequest)
				return
			}
		} else if !r.URL.IsAbs() || r.URL.Scheme != "http" || !validHost(r.URL.Hostname()) || r.URL.User != nil ||
			r.URL.Host == addr || (r.URL.Port() != "" && !validPort(r.URL.Port())) {
			http.Error(w, "an explicit HTTP proxy request is required", http.StatusBadRequest)
			return
		}
		r.Header.Del("Proxy-Authorization")
		forward.ServeHTTP(w, r)
	})
}

func validHost(value string) bool {
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}
	_, err := forkbackend.Domain(value)
	return err == nil
}

func validPort(value string) bool {
	port, err := strconv.ParseUint(value, 10, 16)
	return err == nil && port > 0
}

func bypassHost(host string, exclusions []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	for _, domain := range exclusions {
		domain = strings.ToLower(strings.TrimPrefix(domain, "."))
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func renderPAC(addr string, exclusions []string) []byte {
	excluded, _ := json.Marshal(exclusions)
	target, _ := json.Marshal("PROXY " + addr)
	assetHost, _ := json.Marshal(constants.LocalEndpointHost)
	return fmt.Appendf(nil, `function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\.$/, "");
  var proxy = %s;
  if (host === %s) return proxy;
  if (host.indexOf(".") === -1 || host.indexOf(":") !== -1 ||
      /^\d+\.\d+\.\d+\.\d+$/.test(host) || /\.(local|localhost)$/.test(host)) return "DIRECT";
  var excluded = %s;
  for (var i = 0; i < excluded.length; i++) {
    var domain = excluded[i].toLowerCase().replace(/^\./, "");
    if (host === domain || host.slice(-(domain.length + 1)) === "." + domain) return "DIRECT";
  }
  return proxy;
}
`, target, assetHost, excluded)
}
