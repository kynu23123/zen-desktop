# Filter HTTP and HTTPS on Windows

`zenctl proxy serve` reuses Zen’s proxy, URL rule engine, and cosmetic filtering. It can block an ad request by path while allowing other requests to the same domain. It can also hide matching page elements with CSS.

Start the proxy in Command Prompt:

```bat
zenctl.exe proxy serve -allow-https-interception -easylist -easyprivacy -youtube-prerolls -ca-out "%TEMP%\zen-fork-session-1.cer"
```

Choose a new certificate filename for each session. The two list options download official EasyList ad rules and EasyPrivacy tracker rules once over HTTPS. For offline lists, pass `-list PATH_TO_LIST` instead. You can repeat `-list` and `-exclude`, which extends Zen’s built-in sensitive destination exclusions. The proxy loads supported block, exception, and cosmetic rules. Downloaded lists cannot inject scripts or add request and response rewrite modifiers or remote includes.

`-youtube-prerolls` separately enables a bundled script for `https://www.youtube.com`. It clicks an available Skip button. When a visible ad label confirms that the video is an ad, it can speed up playback and restores the old rate when the ad ends. Firefox testing observed a 15-second pre-roll run at 8× and normal video resume at 1×. The script does not seek, use player internals, or try to override playback errors. Ads or player variants it cannot identify can still play. The same script is available as a standalone companion in [the extension directory](../internal/asset/youtube). Load that folder as an unpacked Chromium extension or a temporary Firefox add-on to try it without the proxy. Use one of the two modes.

The Windows proxy reads the same local domain rules as DNS. It also enforces app-specific rules when Windows identifies the owner of the local connection. An executable basename identifies the app for filtering; it is not a security boundary or a package signature. Changes become visible to the running proxy on its next state refresh. Retention is off by default. To record bounded proxy metadata, set retention with `zenctl.exe config set -retention-hours 24` and pass `-record-metadata` at proxy startup. Use `connections watch -history`, `privacy scores`, and `bandwidth` to inspect the resulting evidence.

## Try it without changing Windows settings

Start the proxy with `-list docs\fork-fixtures\proxy-rules.txt` from the checkout. In a second Command Prompt, try this request through the proxy and trust the generated certificate only for this command:

```bat
curl.exe --proxy http://127.0.0.1:8079 --ssl-revoke-best-effort --cacert "%TEMP%\zen-fork-session-1.cer" -I https://example.test/sponsored.js
```

The synthetic rule returns HTTP 403 before the proxy connects to the example origin. Windows curl uses the supplied CA file to validate the certificate and can tolerate the session CA having no revocation server. [curl option reference](https://curl.se/docs/manpage.html#--ssl-revoke-best-effort)

## Use it with Chrome and other Windows apps

1. Save your existing proxy settings. Leave the proxy terminal open.
2. To let apps in your account trust this session, open `certmgr.msc` and import the generated public certificate under **Trusted Root Certification Authorities → Certificates** for the current user. Check that the certificate’s thumbprint matches the `windows_certificate_thumbprint` printed by the CLI. The trust change lets the local proxy issue certificates for the HTTPS sites it inspects. [Microsoft’s certificate store guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/inspect-certificates-manage-certificate-stores)
3. Open **Settings → Network & internet → Proxy → Use setup script**. Enter the `pac` URL printed by the CLI. It is `http://127.0.0.1:8079/zen.pac` on the default port. [Windows proxy instructions](https://support.microsoft.com/en-gb/windows/experience/connectivity-networking/use-a-proxy-server-in-windows)
4. When finished, restore your previous proxy settings. In `certmgr.msc`, remove the session certificate with the matching thumbprint. Then stop the proxy with Ctrl+C.

The program does not modify proxy settings or the trust store. The signing key exists only in memory and each session lasts at most eight hours. Origin TLS verification remains enabled. Failed handshakes do not create automatic exemptions. The proxy listens on IPv4 loopback. With recording enabled it saves domain, executable basename when known, rule result, upstream TCP peer for completed responses, and measured response body bytes. It does not store URLs, headers, credentials, payloads, or video information.

This covers traffic from apps that follow the configured proxy and accept its certificate. Some apps use direct connections or require a particular server certificate. The bundled pre-roll feature works in the YouTube web player where it can identify the ad state.
