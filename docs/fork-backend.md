# Zen fork backend

`zenctl` starts without Wails. The terminal's full proxy mode and Zen's desktop client share the existing filter builder, list cache, DNS-over-HTTPS resolver, CNAME filtering, rule engines, and per-app routing. Both can enforce the fork's policy and generate metadata when enabled. The fork builds on upstream revision `769b39578a6e21e3c908c5ad8cf71c5c1c98f6ae` and retains the MIT `LICENSE`, `COPYING.md`, and bundled notices.

Build with Go 1.27.3 or a compatible newer Go toolchain. From Windows Command Prompt in the checkout:

```bat
go build -tags prod -o zenctl.exe ./cmd/zenctl
zenctl.exe help
zenctl.exe status
zenctl.exe dashboard -dns 127.0.0.1:5353
zenctl.exe config get
zenctl.exe config set -retention-hours 24
zenctl.exe profile get
zenctl.exe profile lists
zenctl.exe profile set -key dns.server -value quad9
zenctl.exe profile set -key routing -file routing.json
zenctl.exe profile set -key backend.record-metadata -value true -approve
zenctl.exe profile list-add -url https://easylist.to/easylist/fanboy-social.txt -name "Fanboy Social"
zenctl.exe profile rules-get
zenctl.exe profile rules-set -file local-rules.txt -approve
zenctl.exe cert status
zenctl.exe proxy system-status
zenctl.exe connections list
zenctl.exe connections watch -interval 2s
zenctl.exe connections list -history
zenctl.exe privacy scores -catalog docs\fork-fixtures\trackers.json -events docs\fork-fixtures\events.json
zenctl.exe rules preview -action block -domain tracker.example -app browser.exe -events docs\fork-fixtures\events.json
zenctl.exe rules apply -action block -domain tracker.example -approve
zenctl.exe rules list
zenctl.exe rules rollback -id RULE_ID -approve
zenctl.exe repair scan -domain tracker.example
zenctl.exe repair apply -id REPAIR_ID -approve
zenctl.exe rules rollback -id REPAIR_ID -approve
zenctl.exe telemetry preview
zenctl.exe telemetry apply -approve PREVIEW_APPROVAL
zenctl.exe telemetry restore -approve PENDING_RESTORE_APPROVAL
zenctl.exe bandwidth
zenctl.exe assistant explain -domain tracker.example
zenctl.exe security check -ca PATH_TO_PUBLIC_CA_PEM
```

Substitute IDs and approval strings from the previous JSON results. The commands are examples grouped by task. Apply a block and query the running DNS service before scanning for a repair. Commands emit JSON, and watch outputs one snapshot per line. Exit codes are 0 for success, 1 for operational errors, and 2 for usage errors.

`profile` edits Zen's native settings. The JSON for `routing` has `mode` (`blocklist` or `allowlist`) and `appPaths` (full executable paths). JSON for `proxy.ignored-hosts` and `dns.system-domains` is an array of domains. `profile rules-set` replaces the native trusted rules with one rule per line. Changes take effect the next time protection starts. Restart the desktop client after making terminal profile edits so it reloads the configuration before saving settings. `config` edits the separate versioned observation store. `-state` relocates that store, while `proxy serve -profile FILE` selects a separate native settings file for one run.

## DNS-only protection

Run `zenctl.exe dns serve -listen 127.0.0.1:5353 -upstream DNS_IP:53`, substituting the literal IP of an existing DNS resolver you intend to use. The upstream must speak TCP DNS. The configured resolver receives allowed questions over plaintext TCP. There is no implicit public resolver, and the service strips client EDNS options before forwarding. This mode uses no certificate or HTTPS proxy. It returns NXDOMAIN when a local domain rule blocks a question. A fresh profile has no domain rules. Start on a test port and direct compatible clients or a test DNS client to it. Standard Windows adapter DNS settings use port 53. Stop the service with Ctrl+C. The service never changes adapter settings, registers a background service, or configures itself as the system resolver.

Protection covers DNS queries that reach this listener and applies to the name queried. Cached answers, direct IP connections, other DNS resolvers, encrypted DNS used by an app, and alternate hosts from CNAME responses can fall outside this coverage. There is no HTTP or HTTPS path inspection. Rules default to exact matches. Pass `-subdomains` to include descendants. In simulation an app-specific rule outranks global rules. Then the closest domain wins, exact wins over subtree at the same domain, and the newest matching rule wins a tie. DNS and the companion have no app identity and enforce/evaluate domain rules only. The Windows HTTP/HTTPS proxy enforces app-specific rules when it can identify the local TCP connection owner. App-specific rules remain simulation-only for DNS. A proposed rule preview compares the current and proposed verdicts over retained local observations by default. Supply `-events` to use sanitized fixture data instead.

The proxy automatically proposes repairs when it records a user navigation blocked by an active local rule. Review pending proposals with `repair list`. A manual repair scan correlates your reported destination with a proxy or DNS block in the last five minutes. Retention must have been enabled when the block happened. This produces a proposal scoped to one exact domain and the current blocking rule. The approval expires in five minutes. Applying it enables the exception for ten minutes and you can roll it back immediately. A changed blocking rule invalidates the exception. An approved repair removes only that local block; independently loaded network lists remain active. DNS exceptions apply across apps using this DNS service because the DNS query does not identify the initiating app. DNS and app caching may outlive the rule, so expiration acts on subsequent queries reaching the listener.

For URL-level filtering and page element hiding on Windows, see [the local HTTP/HTTPS proxy guide](fork-proxy.md).

## What the measurements mean

- Windows TCP snapshots use the system IPv4 and IPv6 established TCP owner tables. The remote socket address is the TCP peer. PID comes from the table. The executable basename is best effort and may be missing when Windows denies access or the process exits. A local listening process can also appear in a snapshot of established sockets. There is no system-wide UDP/QUIC attribution or domain-to-socket guessing.
- DNS observations are separate. They identify the queried domain and any recorded IPv4/IPv6 answer hints, with no inferred process or confirmed destination connection. Events contain no URLs, headers, credentials, or packet payload dumps. A user who enables history may expose visited DNS names to someone who can read their profile.
- Supply `connections list -hosting prefixes.json` for optional offline prefix enrichment. Each row takes `prefix`, optionally `asn`, `organization`, `approximate_region`, and requires `source`. The longest match wins. The same enrichment can be applied to actual upstream peers in `connections list -history -hosting prefixes.json`. DNS answer hints stay separate. The metadata describes network registration or routing information supplied by the file. It does not prove server ownership, what content was sent, or where that data was handled.
- Privacy scoring takes an offline catalog with `domain`, `organization`, `category`, and `source`. Each distinct observed domain matching a known tracker deducts ten points. Unclassified destinations contribute no claim and confidence stays limited. The example fixture is synthetic. Per-app scoring uses attributed proxy observations or sanitized input supplied with `-events`. The small default catalog covers several known Google advertising and analytics services. Pass `-catalog` for broader, maintained coverage. Live DNS history alone cannot yield an app score. The CLI reports the source and domain coverage with the result.
- Bandwidth reports DNS message bytes and their TCP length prefixes separately from measured HTTP response body bytes delivered by the proxy. It excludes headers, TLS and packet overhead, uploads, WebSocket transfers, and incomplete responses. No content is saved. Blocked queries are counted, and estimated blocked bytes stay null. A stopped connection or skipped request does not tell the service how much content it would have transferred.
- State is versioned and stored with a cross-process lock and atomic replacement. The default is zero persisted observations. Opt in for at most seven days or 1,000 observations, whichever comes first. The running DNS service prunes idle history every minute. When it is stopped, the next state access prunes elapsed records. Clearing retention deletes retained DNS and proxy observations from active state. On Windows the default is `%LOCALAPPDATA%\ZenFork\Backend`. You can also use a private local folder with `-state`.

## Companion, assistant, and security

The companion is a Chromium extension protocol server. Set `ZENCTL_COMPANION_TOKEN` to a private, randomly generated secret of at least 32 characters, then start `zenctl.exe companion serve -origin chrome-extension://EXTENSION_ID -cosmetic docs\fork-fixtures\cosmetic.json`. The extension ID is 32 letters in the range a–p. Send a `POST /v1/site` with the exact extension Origin, `Authorization: Bearer TOKEN`, and a JSON object containing only `domain`. The response contains version 1, the policy decision, and exact-site class or ID selectors for a client to apply. The service binds IPv4 loopback, checks Host and Origin, and requires the bearer token. The opt-in [YouTube companion](fork-proxy.md) is packaged separately and can run the bundled player filter directly in the browser. It does not need this loopback API or proxy trust.

The assistant explains decisions locally with deterministic output. An optional existing llama.cpp installation and GGUF model can be used with `assistant explain -domain tracker.example -local-runtime PATH_TO_LLAMA_CLI -local-model PATH_TO_MODEL_GGUF -approve`. The adapter requests offline mode, bounds the run and its output, and passes only the deterministic decision explanation. The model cannot change rules. An incompatible runtime falls back to deterministic output. Use a runtime you trust. Model integration tests simulate inference failure instead of starting or downloading a real model.

The Windows personalization control writes one documented current-user DWORD, `DisableTailoredExperiencesWithDiagnosticData`, under `Software\Policies\Microsoft\Windows\CloudContent`. It controls use of diagnostic data for personalized tips and recommendations. It does not stop diagnostic data collection or modify Defender, Windows Update, or services. Availability depends on Windows edition and policy. Preview reads the setting. Apply requires the preview token, saves the previous value before writing, and Restore requires the saved change's token. Restore refuses to overwrite a differing value that another tool wrote. Registry changes were tested with a fake policy only. See [Microsoft’s policy documentation](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-experience#allowtailoredexperienceswithdiagnosticdata).

The dashboard reports whether loopback DNS and proxy setup endpoints respond, selected current-user Windows proxy indications, and certificate expiry and trust for the public certificate. Pass the proxy port from startup JSON when it is dynamic. The desktop client requires `--allow-https-interception` to start its proxy. Its existing origin TLS compatibility behavior remains available there. The terminal runs with strict origin TLS. Both entry points use the same native profile lock to serialize Windows proxy and CA operations.

The updater previously fetched an HTTPS manifest, then verified the downloaded bytes using the manifest's SHA-256. The updater had no independent signed-manifest check or fork-specific trust root. The fork disables that updater even when an upstream installer or linker setting would enable it. The CLI has no update installation path. There is no signed fork release channel.

Tests use temporary state, local DNS and TCP sockets, fakes for Windows policy and PAC changes, synthetic certificates, and a companion handler test. They leave Windows proxy settings and installed trust unchanged.
