package main

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"time"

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
	return c.emit(map[string]any{
		"state_version": state.Version, "rules": len(state.Rules), "retained_dns_events": len(state.Events), "retention_hours": state.Config.RetentionHours,
		"dns_listener_responding": forkbackend.ProbeDNS(ctx, addr), "coverage": "clients configured to send queries to the DNS listener",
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
	history := flags.Bool("history", false, "read retained DNS observation snapshots")
	interval := flags.Duration("interval", 2*time.Second, "time between watch snapshots")
	hosting := flags.String("hosting", "", "offline JSON prefix table")
	if err := parse(flags, args); err != nil {
		return err
	}
	if *interval < 500*time.Millisecond || *interval > time.Hour {
		return usageError("interval must be between 500ms and 1h")
	}
	if *history && *hosting != "" {
		return usageError("offline hosting enrichment applies only to observed TCP peers")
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
			if state.Events == nil {
				state.Events = []forkbackend.Event{}
			}
			return c.emit(map[string]any{"source": "dns_history", "at": now, "events": state.Events,
				"address_meaning": "DNS answer hints only; no connection or process inferred"})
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
	source := "local_dns_history"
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
	return c.emit(map[string]any{"source": source, "scores": scores, "method": "100 minus 10 per distinct observed known tracker domain, floored at 0. Unknown domains are unclassified and no app score is assigned without attributed tracker evidence."})
}
