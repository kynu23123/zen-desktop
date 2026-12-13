package zenruntime

import (
	"context"
	"net"

	"github.com/irbis-sh/zen-desktop/internal/config"
	"github.com/irbis-sh/zen-desktop/internal/dns/doh"
	"github.com/irbis-sh/zen-desktop/internal/dns/resolver"
	"github.com/irbis-sh/zen-desktop/internal/netmon"
)

// DNS provides Zen's original DoH resolver, CNAME lookup and network-change monitor.
type DNS struct {
	resolver *resolver.Resolver
	monitor  *netmon.Monitor
}

func NewDNS(profile config.DNSConfig, status func(resolver.Status)) *DNS {
	d := &DNS{}
	url, bootstrap, ok := profile.DoHServer()
	if !ok {
		return d
	}
	d.resolver = resolver.New(doh.NewClient(url, bootstrap), profile.SystemDomains, status)
	d.monitor = netmon.New(func(s netmon.State) { d.resolver.SetRouting(s.Domains, s.VPNHandlesAllDNS) }, d.resolver.NetworkChanged)
	return d
}

func (d *DNS) Upstream() (*net.Resolver, func(context.Context, string) []string) {
	if d.resolver == nil {
		return nil, nil
	}
	return d.resolver.NetResolver(), d.resolver.CNAMEs
}

func (d *DNS) Close() {
	if d.resolver != nil {
		d.monitor.Close()
		d.resolver.Close()
	}
}
