# Zen for iOS

This prototype adds an iOS app and URL Filter extension to the Zen fork. It does not rely on Safari or install a local root CA. The three controls enable device-wide encrypted DNS, a real IKEv2 VPN, and Apple’s URL Filter for supported requests inside apps. They require separate server configuration. The app does not collect traffic or send analytics.

## DNS server

The Go server reuses Zen's DNS-over-HTTPS client and domain rule precedence. It accepts DNS wire-format GET and POST requests and uses TLS for incoming and upstream traffic. It does not write query or answer logs. The operator-selected upstream resolver receives allowed DNS questions without client EDNS options. Keep HTTP access logging disabled on any forwarding server because the URL path carries a secret and GET includes the DNS question.

```sh
go test ./cmd/zendoh ./internal/mobiledns
go build -o zendoh ./cmd/zendoh
export ZEN_DOH_ACCESS_TOKEN="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
./zendoh -listen 127.0.0.1:8443 -policy ios/deploy/policy.json \
  -upstream https://resolver.example.invalid/dns-query \
  -tls-cert /path/to/fullchain.pem -tls-key /path/to/private-key.pem
```

Replace the example upstream and certificate paths. The default listen address is private. To let your phone connect, use a reachable TLS listener with a publicly trusted certificate for your DNS hostname. Keep the access token private and rotate it if exposed. Never start a resolver with an upstream that points back to itself. The phone needs the DNS origin, one or more resolver IP addresses, the token, and an **Ads**, **Trackers**, or **Ads and trackers** selection. iOS controls whether the saved DNS profile is enabled. The server policy is read at startup. Its example rules are a starter list and contain no tested SoundCloud domains.

## VPN with encrypted DNS

The app uses Apple's native IKEv2 client to connect to an existing, trusted gateway and uses Keychain for the EAP password. Set up a strongSwan gateway using `deploy/swanctl.conf.example` and an EAP-MSCHAPv2 account. Replace the hostname, use a matching certificate from a CA iOS already trusts, and enable the server’s EAP, certificate, forwarding, and egress capabilities. Put secrets in an operator-managed configuration file readable only by the service. The starter gateway config is IPv4. Qualify IPv6 separately before claiming dual-stack VPN coverage.

The gateway announces the private resolver address `10.66.0.1` to connected clients. Assign that address on the gateway, reserve the tunnel subnet, and permit TCP/UDP DNS on it only for VPN clients. Bind dnsdist there with `deploy/dnsdist.conf.example`. It forwards over verified TLS to `zendoh` on the same gateway. Change the example TLS name to match the resolver certificate and supply the same DNS token through the service environment. DNS packets between the phone and this private address travel inside IPsec. The next hop to Zen uses DNS-over-HTTPS. The DNS preset selected in the phone's standalone DNS section applies outside the tunnel. Inside it, the gateway's DoH path controls the preset.

Configure and test forwarding, certificate renewal, and the private DNS listener on a gateway you control. Do not expose port 53 to the public Internet. The app does not provision or operate a hosted VPN server. [Apple Personal VPN](https://developer.apple.com/documentation/networkextension/personal-vpn) · [strongSwan iOS interoperability](https://docs.strongswan.org/docs/latest/interop/ios.html) · [dnsdist DoH forwarding](https://www.dnsdist.org/guides/dns-over-https.html#outgoing)

## URL filter

This Apple API requires iOS 26 or later. Generate the prefilter and matching PIR dataset using Apple's Bloom filter tool. Use `ZenURLFilter/FilterData/input_urls.txt` as the first synthetic test. Place the generated `bloom_filter.plist` in that folder. Configure the matching PIR use case as `<app bundle ID>.url.filtering`, point the app at that server at build time, and provide its authentication token in the app. The extension checks the generated file, supplies its exact data to iOS, and uses a stable tag. Zen leaves requests open if the PIR service fails. Distribution-signed builds need Apple's relay setup.

Apple applies URL rules automatically to WebKit and URLSession requests. The API does not expose a URL history to Zen or rewrite audio/video streams. The fixture has no SoundCloud or YouTube rules. Verify a separate ad domain or URL in the native app before adding a service-specific default. [Apple URL Filter example](https://developer.apple.com/documentation/networkextension/filtering-traffic-by-url) · [Bloom filter tooling](https://developer.apple.com/documentation/networkextension/using-the-bloom-filter-tool) · [PIR server setup](https://developer.apple.com/documentation/networkextension/setting-up-a-pir-server-for-url-filtering)

## Install and test

If you use Windows, see [DNS profile testing and cloud TestFlight builds](WINDOWS-TESTING.md).

Open `ios/ZenMobile.xcodeproj` in Xcode 26 or later. Select a development team for both targets. Set the following in the ignored `ios/Local.xcconfig`, using a bundle identifier registered to your team and a hostname for your actual PIR service:

```text
DEVELOPMENT_TEAM = YOURTEAMID
ZEN_BUNDLE_ID = your.registered.bundle.id
ZEN_PIR_HOST = pir.example.invalid
```

Build and run the `ZenMobile` target on an iPhone. Approve each iOS network configuration when prompted. Signing, entitlements, and a real device are required to exercise the network features. Compiling for the simulator only checks source and project integration.

1. Start with VPN and URL Filter off. Apply the DNS profile and test on Wi-Fi and cellular with a known blocked domain and a normal website.
2. Connect the VPN. Verify traffic uses the gateway and that the same DNS rule still works through its private resolver. Verify DNS and connectivity after disconnecting. Check IPv6 on the networks you intend to support.
3. Enable the URL filter and test the synthetic URL through a client using Apple's supported networking APIs. A different URL on the same origin should still load.
4. Test SoundCloud’s native app with one layer enabled at a time, then together. Compare ad playback, normal tracks, seeking, and track changes. Treat any unverified native app as unsupported by the URL rules.

The first build is a validation target. Apple applies additional rules to apps offering public VPN service. [App Review VPN guidelines](https://developer.apple.com/app-store/review/guidelines/#vpn-apps)
