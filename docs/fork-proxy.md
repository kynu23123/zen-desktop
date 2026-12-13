# Use Zen’s full proxy from Command Prompt

`zenctl proxy serve` defaults to Zen’s native profile. It uses the desktop filter list cache, URL rules, exceptions, request and response modifiers, cosmetic filters, trusted scriptlets, per-app routing, and configured DNS resolution. Edit the shared settings with `profile` commands. Use `-cache-only` to skip list refreshes and check startup JSON for failed, partial, or stale lists.

## Try the proxy without changing Windows settings

From the source checkout, choose a new certificate path for each test session:

```bat
zenctl.exe proxy serve -isolated -allow-https-interception -port 8079 -list docs\fork-fixtures\proxy-rules.txt -ca-out "%TEMP%\zen-fork-test.cer"
```

Then use a second Command Prompt:

```bat
curl.exe --proxy http://127.0.0.1:8079 --ssl-revoke-best-effort --cacert "%TEMP%\zen-fork-test.cer" -I https://example.test/sponsored.js
```

The test rule returns HTTP 403 before the proxy connects to the example origin. `-isolated` loads only explicitly supplied filters. It supports block, exception, and cosmetic rules. `-list` files also use this restricted trust level when added to the full profile. Full Zen rules and privileged actions are configured through `profile rules-set` and trusted native lists.

## Use the full profile with Chrome and other Windows apps

Run these from Command Prompt after closing any running Zen proxy. `cert install` installs Zen’s root for your Windows account. Trusting it lets the local proxy issue certificates for HTTPS sites it inspects.

```bat
zenctl.exe profile get
zenctl.exe cert status
zenctl.exe cert install -approve
zenctl.exe proxy serve -allow-https-interception -use-zen-ca -windows-system-proxy
```

The last command runs in the foreground. It starts Zen’s PAC server using the profile’s PAC port and temporarily sets the Windows account’s proxy configuration script. It refuses to replace an existing configured PAC, an enabled manual proxy, or an unfinished terminal proxy session. Ctrl+C restores the setting. If the process is killed, close it before running `zenctl.exe proxy system-restore -approve`. Use `zenctl.exe cert remove -approve` when you no longer want to trust the persistent root. That affects both Zen entry points. To set the key location before installing, use `zenctl.exe cert storage -value disk -approve` or `-value hardware -approve`. Production Windows builds use the TPM for hardware storage on supported machines.

Leaving off `-windows-system-proxy` lets you configure an individual client with the `proxy` or `pac` URL from startup JSON. Using `-ca-out` instead of `-use-zen-ca` creates an ephemeral signing key and exports only the public certificate. A fresh full profile only chooses a fixed port if the user configures one. The session prints the actual port on startup.

Windows clients must use the proxy and trust its certificate to receive HTTPS filtering. Apps that connect directly, use an unsupported protocol, or reject the local certificate may fall outside coverage. Zen excludes sensitive and configured destinations. The terminal path keeps origin certificate verification on and does not create automatic host exceptions after failed handshakes.

## YouTube and observability

Add `-youtube-prerolls` for a session, or run `zenctl.exe profile set -key backend.youtube-prerolls -value true -approve`. The bundled YouTube player filter clicks an available Skip button and can accelerate playback when a visible ad label confirms the video is an ad. It restores the previous speed when the ad ends. Player variants or ads it cannot identify may still play. The same filter can run directly in a browser from the [extension directory](../internal/asset/youtube).

The proxy uses the same local allow and block rules as DNS, including per-app rules when Windows can identify the local TCP owner. Use `rules preview` to evaluate a change, or `repair list` to review temporary exceptions proposed for a user navigation blocked by a local rule. Zen’s own block page also supports one approved retry of the exact blocked URL.

To retain bounded metadata, run `zenctl.exe config set -retention-hours 24` and start the proxy with `-record-metadata` or enable `backend.record-metadata` in the profile. Use `connections watch -history`, `privacy scores`, and `bandwidth` to read the result. Events can contain the domain, executable basename when known, decision, measured response body bytes, and actual upstream TCP peer. The metadata store excludes URLs, headers, credentials, and payloads.
