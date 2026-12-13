package sysproxy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/netip"
	"strings"
	"text/template"

	"github.com/irbis-sh/zen-desktop/internal/constants"
)

var (
	pacTemplate = template.Must(template.New("pac").Parse(`function FindProxyForURL(url, host) {
 host = host.toLowerCase().replace(/\.$/, "");
 if (host == "{{.LocalEndpointHost}}") {
  return "PROXY 127.0.0.1:{{.ProxyPort}}";
 }
 if (host.indexOf(".") === -1 || host.indexOf(":") !== -1 || /^\d+\.\d+\.\d+\.\d+$/.test(host)
     || dnsDomainIs(host, ".local") || dnsDomainIs(host, ".localhost")) {
  return "DIRECT";
 }
 var excludedHosts = {{.ExcludedHosts}};
 for (var i = 0; i < excludedHosts.length; i++) {
  var name = excludedHosts[i];
  if (host == name || dnsDomainIs(host, "." + name)) {
   return "DIRECT";
  }
 }
 return "PROXY 127.0.0.1:{{.ProxyPort}}{{if .Fallback}}; DIRECT{{end}}";
}`))
	directPAC = []byte(`function FindProxyForURL(url, host) { return "DIRECT"; }`)
	//go:embed exclusions/common.txt
	commonExcludedHosts []byte
)

// RenderPAC serves the same Zen exclusions in desktop and terminal profiles.
func RenderPAC(proxyPort int, ignored []string, fallback bool) []byte {
	hosts, _ := json.Marshal(buildExcludedHosts(ignored))
	var buf bytes.Buffer
	pacTemplate.Execute(&buf, struct {
		ProxyPort         int
		LocalEndpointHost string
		ExcludedHosts     string
		Fallback          bool
	}{proxyPort, constants.LocalEndpointHost, string(hosts), fallback})
	return buf.Bytes()
}

// BypassPolicy keeps sensitive hosts out of inspection even when an application skips PAC resolution.
func BypassPolicy(ignored []string) func(string) bool {
	names := buildExcludedHosts(ignored)
	return func(host string) bool {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host == constants.LocalEndpointHost {
			return false
		}
		if !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
			return true
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return true
		}
		for _, name := range names {
			if host == name || strings.HasSuffix(host, "."+name) {
				return true
			}
		}
		return false
	}
}

func buildExcludedHosts(ignored []string) []string {
	hosts := make([]string, 0, len(ignored)+100)
	add := func(raw string) {
		name := strings.ToLower(strings.TrimSpace(raw))
		name = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(name, "*."), "."), ".")
		if name != "" {
			hosts = append(hosts, name)
		}
	}
	for _, data := range [][]byte{commonExcludedHosts, platformSpecificExcludedHosts} {
		for _, line := range strings.Split(string(data), "\n") {
			host, _, _ := strings.Cut(line, "#")
			add(host)
		}
	}
	for _, host := range ignored {
		add(host)
	}
	return hosts
}
