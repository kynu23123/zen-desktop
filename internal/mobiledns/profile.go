package mobiledns

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"text/template"
)

const (
	profileAds      = "ads"
	profileTrackers = "trackers"
	profileBoth     = "ads-and-trackers"
)

// WriteAppleProfile writes a removable configuration profile containing one DNS payload.
func WriteAppleProfile(w io.Writer, origin, token, preset string, servers []string) error {
	endpoint, err := appleEndpoint(origin, token, preset)
	if err != nil {
		return err
	}
	for _, value := range servers {
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" || !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("resolver IP addresses must be IPv4 or IPv6 unicast addresses")
		}
	}
	return appleProfile.Execute(w, struct {
		URL, RootUUID, DNSUUID string
		Servers                []string
	}{endpoint, profileUUID(), profileUUID(), servers})
}

func appleEndpoint(origin, token, preset string) (string, error) {
	if err := validateToken(token); err != nil {
		return "", err
	}
	switch preset {
	case profileAds, profileTrackers, profileBoth:
	default:
		return "", errors.New("preset must be ads, trackers, or ads-and-trackers")
	}
	server, err := url.Parse(origin)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil ||
		server.ForceQuery || server.RawQuery != "" || server.Fragment != "" || server.RawPath != "" ||
		(server.Path != "" && server.Path != "/") {
		return "", errors.New("origin must be an HTTPS server origin without credentials, a path, query, or fragment")
	}
	if server.Port() != "" {
		port, err := strconv.ParseUint(server.Port(), 10, 16)
		if err != nil || port == 0 {
			return "", errors.New("origin must use a valid HTTPS port")
		}
	}
	return server.JoinPath("dns-query", token, preset).String(), nil
}

func validateToken(token string) error {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(decoded) < 24 || len(decoded) > 64 ||
		base64.RawURLEncoding.EncodeToString(decoded) != token {
		return errors.New("access token must encode 24–64 random bytes as unpadded base64url")
	}
	return nil
}

func profileUUID() string {
	var value [16]byte
	rand.Read(value[:])
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", value[:4], value[4:6], value[6:8], value[8:10], value[10:])
}

var appleProfile = template.Must(template.New("apple-dns-profile").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadType</key><string>Configuration</string>
    <key>PayloadIdentifier</key><string>org.zenfork.encrypted-dns</string>
    <key>PayloadUUID</key><string>{{.RootUUID}}</string>
    <key>PayloadVersion</key><integer>1</integer>
    <key>PayloadDisplayName</key><string>Zen Encrypted DNS</string>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
            <key>PayloadIdentifier</key><string>org.zenfork.encrypted-dns.resolver</string>
            <key>PayloadUUID</key><string>{{.DNSUUID}}</string>
            <key>PayloadVersion</key><integer>1</integer>
            <key>PayloadDisplayName</key><string>Zen Encrypted DNS</string>
            <key>DNSSettings</key>
            <dict>
                <key>DNSProtocol</key><string>HTTPS</string>
                <key>ServerURL</key><string>{{html .URL}}</string>
                {{- if .Servers }}
                <key>ServerAddresses</key>
                <array>{{range .Servers}}<string>{{html .}}</string>{{end}}</array>
                {{- end }}
            </dict>
        </dict>
    </array>
</dict>
</plist>
`))
