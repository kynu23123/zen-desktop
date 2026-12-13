// Package headlessproxy runs Zen's filter without the desktop UI or system configuration writes.
package headlessproxy

import (
	"context"
	"crypto/sha1" // The Windows certificate store uses SHA-1 as a lookup identifier.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/asset"
	"github.com/irbis-sh/zen-desktop/internal/certgen"
	"github.com/irbis-sh/zen-desktop/internal/certstore"
	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/constants"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
	"github.com/irbis-sh/zen-desktop/internal/privacyproxy"
	"github.com/irbis-sh/zen-desktop/internal/process"
	"github.com/irbis-sh/zen-desktop/internal/proxy"
	"github.com/irbis-sh/zen-desktop/internal/routing"
	"github.com/irbis-sh/zen-desktop/internal/sysproxy"
	"github.com/irbis-sh/zen-desktop/internal/zenruntime"
)

type Options struct {
	Port                 uint16
	PublicCAPath         string
	InstalledCA          *certstore.CA
	Lists                []string
	EasyList             bool
	EasyPrivacy          bool
	YouTubePrerolls      bool
	AdditionalExclusions []string
	Consent              bool
	StateStore           *forkbackend.Store
	RecordMetadata       bool
	Profile              *config.Config
	CachePath            string
	CacheOnly            bool
	SystemPAC            *sysproxy.Manager
}

type Status struct {
	Proxy                        string    `json:"proxy"`
	PAC                          string    `json:"pac"`
	CertificateSHA256            string    `json:"certificate_sha256"`
	WindowsCertificateThumbprint string    `json:"windows_certificate_thumbprint"`
	CertificateExpires           time.Time `json:"certificate_expires"`
	YouTubePrerolls              bool      `json:"youtube_preroll_filter"`
	Profile                      string    `json:"filter_profile"`
	ListsFailed                  bool      `json:"filter_lists_failed"`
	ListsPartial                 bool      `json:"filter_lists_partial"`
	ListsStale                   bool      `json:"filter_lists_stale"`
	WindowsSystemProxy           bool      `json:"windows_system_proxy"`
}

func Serve(ctx context.Context, options Options, ready func(Status) error) (err error) {
	if !options.Consent {
		return errors.New("explicit consent to local HTTPS interception is required")
	}
	if (options.PublicCAPath != "") == (options.InstalledCA != nil) {
		return errors.New("select an installed CA or a new session certificate path")
	}
	if options.Profile == nil && len(options.Lists) == 0 && !options.EasyList && !options.EasyPrivacy && !options.YouTubePrerolls {
		return errors.New("select at least one filter or feature")
	}
	if len(options.Lists) > 8 || len(options.AdditionalExclusions) > 128 {
		return errors.New("too many local filter files or excluded domains")
	}
	var ignored []string
	var routingConfig config.RoutingConfig
	var dnsConfig config.DNSConfig
	profileName := "isolated"
	if options.Profile != nil {
		profileName = "zen"
		ignored = append(ignored, options.Profile.GetIgnoredHosts()...)
		routingConfig = options.Profile.GetRouting()
		dnsConfig = options.Profile.GetDNS()
	}
	route := routing.NewPolicy(routingConfig).Route
	exclusions := ignored
	for _, value := range options.AdditionalExclusions {
		domain, err := forkbackend.Domain(value)
		if err != nil {
			return fmt.Errorf("invalid excluded domain: %w", err)
		}
		exclusions = append(exclusions, domain)
	}

	built, err := loadFilter(ctx, options)
	if err != nil {
		return err
	}
	policy, err := privacyproxy.New(built.Filter, options.StateStore, options.RecordMetadata)
	if err != nil {
		return err
	}
	var ca certstore.CA
	orgName := constants.OrgName
	if options.InstalledCA == nil {
		ca, err = generateCA(time.Now())
		if err != nil {
			return err
		}
		orgName = "Zen Fork"
	} else {
		ca = *options.InstalledCA
	}
	generator := certgen.NewFromCA(ca, orgName)
	inspection := proxy.InspectionPolicy{BypassHost: sysproxy.BypassPolicy(exclusions)}
	if options.RecordMetadata {
		inspection.Observe = policy.Observe
	}
	dns := zenruntime.NewDNS(dnsConfig, nil)
	defer dns.Close()
	netResolver, cnames := dns.Upstream()
	forward, err := proxy.NewProxy(policy, generator, int(options.Port), route, constants.LocalEndpointHost, asset.NewHandler(built.Assets), netResolver, cnames, inspection)
	if err != nil {
		return err
	}
	defer forward.Stop()

	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(options.Port))))
	if err != nil {
		return fmt.Errorf("listen on IPv4 loopback: %w", err)
	}
	defer ln.Close()
	if options.PublicCAPath != "" {
		if err := writePublicCA(options.PublicCAPath, ca.Cert.Raw); err != nil {
			return err
		}
	}

	addr := ln.Addr().String()
	digest := sha256.Sum256(ca.Cert.Raw)
	thumbprint := sha1.Sum(ca.Cert.Raw) // Only for exact certificate identification and removal.
	ctx, cancel := context.WithDeadline(ctx, ca.Cert.NotAfter)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); policy.Run(ctx) }()
	defer func() { cancel(); <-done }()
	if options.Profile != nil {
		if err := built.Whitelist.Start(); err != nil {
			return fmt.Errorf("start Zen block-page approval: %w", err)
		}
		defer built.Whitelist.Stop()
	}
	srv := &http.Server{Handler: proxyHandler(addr, exclusions, route, forward), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 64 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	pac := "http://" + addr + "/zen.pac"
	if options.SystemPAC != nil {
		if err := options.SystemPAC.Set(ln.Addr().(*net.TCPAddr).Port, exclusions, route); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, options.SystemPAC.Clear()) }()
		pac = options.SystemPAC.PACURL()
	}
	if err := ready(Status{Proxy: addr, PAC: pac, CertificateSHA256: hex.EncodeToString(digest[:]),
		WindowsCertificateThumbprint: hex.EncodeToString(thumbprint[:]), CertificateExpires: ca.Cert.NotAfter, YouTubePrerolls: options.YouTubePrerolls, Profile: profileName, ListsFailed: built.Outcome.Failed, ListsPartial: built.Outcome.Truncated, ListsStale: built.Outcome.ServedStale, WindowsSystemProxy: options.SystemPAC != nil}); err != nil {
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

func proxyHandler(addr string, exclusions []string, route func(string) routing.Route, forward http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(addr)
	portNumber, _ := strconv.Atoi(port)
	pac := sysproxy.RenderPAC(portNumber, exclusions, false)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.Host == addr && r.URL.Path == "/zen.pac" && !r.URL.IsAbs() && r.URL.RawQuery == "" {
			w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if info, err := process.FindByRequest(r); err == nil && route(info.ExecutablePath) == routing.Direct {
				_, _ = io.WriteString(w, `function FindProxyForURL(url, host) { return "DIRECT"; }`)
			} else if route("") == routing.Direct {
				_, _ = io.WriteString(w, `function FindProxyForURL(url, host) { return "DIRECT"; }`)
			} else {
				_, _ = w.Write(pac)
			}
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
