package mobiledns

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestAppleProfileContainsOnlyRemovableDNSConfiguration(t *testing.T) {
	t.Parallel()
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{17}, 32))
	var out bytes.Buffer
	if err := WriteAppleProfile(&out, "https://dns.example.test:8443/", token, profileTrackers, []string{"192.0.2.7", "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	profile := out.String()
	decoder := xml.NewDecoder(strings.NewReader(profile))
	for {
		if _, err := decoder.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	for _, expected := range []string{
		"<string>com.apple.dnsSettings.managed</string>",
		"<string>https://dns.example.test:8443/dns-query/" + token + "/trackers</string>",
		"<string>192.0.2.7</string>", "<string>2001:db8::1</string>",
	} {
		if !strings.Contains(profile, expected) {
			t.Error("missing an expected DNS profile field")
		}
	}
	for _, forbidden := range []string{"PayloadRemovalDisallowed", "ProhibitDisablement", "com.apple.vpn.managed", "com.apple.security.root"} {
		if strings.Contains(profile, forbidden) {
			t.Errorf("profile contains unexpected key or payload %q", forbidden)
		}
	}
}

func TestAppleProfileRejectsInvalidEndpoint(t *testing.T) {
	t.Parallel()
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{17}, 32))
	for _, input := range []struct {
		name, origin, token, preset string
		ips                         []string
	}{
		{"plaintext", "http://dns.example.test", token, profileAds, nil},
		{"embedded credentials", "https://name@dns.example.test", token, profileAds, nil},
		{"unexpected path", "https://dns.example.test/other", token, profileAds, nil},
		{"bad token", "https://dns.example.test", token + "\n", profileAds, nil},
		{"unknown preset", "https://dns.example.test", token, "everything", nil},
		{"bad IP", "https://dns.example.test", token, profileBoth, []string{"fe80::1%en1"}},
	} {
		t.Run(input.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			if err := WriteAppleProfile(&out, input.origin, input.token, input.preset, input.ips); err == nil || out.Len() != 0 {
				t.Fatal("invalid configuration produced a profile")
			}
		})
	}
}
