package main

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/certstore"
	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/forkbackend"
)

func (c cli) dashboard(ctx context.Context, args []string, now time.Time) error {
	flags := options()
	dns := flags.String("dns", "127.0.0.1:53", "loopback resolver endpoint for health check")
	ca := flags.String("ca", "", "public CA certificate file")
	proxy := flags.String("proxy", "127.0.0.1:8079", "loopback proxy setup endpoint for health check")
	if err := parse(flags, args); err != nil {
		return err
	}
	addr, err := address(*dns)
	if err != nil {
		return err
	}
	if !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return usageError("DNS health probe requires a loopback address and a nonzero port")
	}
	proxyAddr, err := address(*proxy)
	if err != nil {
		return err
	}
	if !proxyAddr.Addr().IsLoopback() || proxyAddr.Port() == 0 {
		return usageError("proxy health probe requires a loopback address and a nonzero port")
	}
	state, err := c.state.Read(now)
	if err != nil {
		return err
	}
	var dnsEvents int
	for _, event := range state.Events {
		if event.Source == "dns" {
			dnsEvents++
		}
	}
	if *ca == "" {
		path := certstore.PublicCertificatePath(config.DataDir)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			*ca = path
		}
	}
	return c.emit(map[string]any{
		"state_version": state.Version, "rules": len(state.Rules), "retained_dns_events": dnsEvents,
		"retained_events": len(state.Events), "retention_hours": state.Config.RetentionHours,
		"dns_listener_responding": forkbackend.ProbeDNS(ctx, addr), "coverage": "configured DNS clients and HTTP(S) applications using Zen's proxy",
		"listener_exposure": "fork services bind IPv4 loopback", "proxy_pac_responding": probePAC(ctx, proxyAddr),
		"dns_mode_https_interception": false,
		"system_proxy":                forkbackend.ProxyStatus(), "certificate": forkbackend.CheckCertificate(*ca, now),
		"update_policy": "automatic updates disabled; no signed fork update channel configured",
	})
}

func probePAC(ctx context.Context, address netip.AddrPort) bool {
	client := &http.Client{Timeout: 750 * time.Millisecond, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address.String()+"/zen.pac", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	media, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return resp.StatusCode == http.StatusOK && media == "application/x-ns-proxy-autoconfig"
}

func (c cli) connections(ctx context.Context, args []string, action string) error {
	flags := options()
	history := flags.Bool("history", false, "read retained DNS and proxy observations")
	interval := flags.Duration("interval", 2*time.Second, "time between watch snapshots")
	hosting := flags.String("hosting", "", "offline JSON prefix table")
	if err := parse(flags, args); err != nil {
		return err
	}
	if *interval < 500*time.Millisecond || *interval > time.Hour {
		return usageError("interval must be between 500ms and 1h")
	}
	var records []forkbackend.HostingRecord
	if err := readOptional(*hosting, &records); err != nil {
		return err
	}
	if err := forkbackend.ValidateHosting(records); err != nil {
		return err
	}
	snapshot := func() error {
		now := time.Now().UTC()
		if *history {
			state, err := c.state.Read(now)
			if err != nil {
				return err
			}
			type row struct {
				forkbackend.Event
				Hosting *forkbackend.HostingRecord `json:"inferred_network,omitempty"`
			}
			rows := make([]row, 0, len(state.Events))
			for _, event := range state.Events {
				entry := row{Event: event}
				if event.Peer != nil {
					entry.Hosting = forkbackend.InferHosting(event.Peer.Addr(), records)
				}
				rows = append(rows, entry)
			}
			return c.emit(map[string]any{"source": "local_observations", "at": now, "events": rows,
				"address_meaning": "actual_peer is the proxy upstream socket endpoint; DNS answers are hints only; network ownership and region are inferences"})
		}
		endpoints, err := tcpSnapshot()
		if err != nil {
			return err
		}
		type row struct {
			connectionEndpoint
			Hosting *forkbackend.HostingRecord `json:"inferred_network,omitempty"`
		}
		rows := make([]row, 0, len(endpoints))
		for _, e := range endpoints {
			rows = append(rows, row{e, forkbackend.InferHosting(e.IP, records)})
		}
		return c.emit(map[string]any{"source": "windows_tcp_snapshot", "at": now, "connections": rows,
			"address_meaning": "TCP peer IP; optional prefix metadata describes a network, not application ownership or data processing location"})
	}
	if err := snapshot(); err != nil || action == "list" {
		return err
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := snapshot(); err != nil {
				return err
			}
		}
	}
}

func (c cli) scores(args []string, now time.Time) error {
	flags := options()
	catalogPath := flags.String("catalog", "", "offline JSON tracker catalog")
	eventsPath := flags.String("events", "", "sanitized metadata fixture")
	if err := parse(flags, args); err != nil {
		return err
	}
	var catalog []forkbackend.Tracker
	if err := readOptional(*catalogPath, &catalog); err != nil {
		return err
	}
	var events []forkbackend.Event
	catalogSource := "starter_catalog"
	if *catalogPath == "" {
		catalog = forkbackend.StarterTrackerCatalog()
	} else {
		catalogSource = "caller_supplied_catalog"
	}
	source := "local_observations"
	if *eventsPath != "" {
		if err := readOptional(*eventsPath, &events); err != nil {
			return err
		}
		source = "caller_supplied_metadata"
	} else {
		state, err := c.state.Read(now)
		if err != nil {
			return err
		}
		events = state.Events
	}
	scores, err := forkbackend.Scores(events, catalog)
	if err != nil {
		return err
	}
	return c.emit(map[string]any{"source": source, "catalog": catalogSource, "scores": scores, "method": "100 minus 10 per distinct observed known tracker domain, floored at 0. Unknown domains are unclassified and no app score is assigned without attributed tracker evidence."})
}
