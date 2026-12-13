# Filter HTTP and HTTPS on Windows

`zenctl proxy serve` reuses Zen’s proxy, URL rule engine, and cosmetic filtering. It can block an ad request by path while allowing other requests to the same domain. It can also hide matching page elements with CSS.

Start the proxy in Command Prompt:

```bat
zenctl.exe proxy serve -allow-https-interception -easylist -ca-out "%TEMP%\zen-fork-session-1.cer"
```

Choose a new certificate filename for each session. `-easylist` downloads the publisher’s filter text once over HTTPS. For an offline list, replace `-easylist` with `-list PATH_TO_LIST`. You can repeat `-list` and `-exclude`, which extends Zen’s built-in list of sensitive destinations to leave uninspected. The proxy loads supported block, exception, and cosmetic rules. It skips script injection, request and response rewrite modifiers, and remote includes. The DNS rule store is separate.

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

The program does not modify proxy settings or the trust store. The signing key exists only in memory and each session lasts at most eight hours. Origin TLS verification remains enabled. Failed handshakes do not create automatic exemptions. The proxy listens on IPv4 loopback and does not write browsing records.

This covers traffic from apps that follow the configured proxy and accept its certificate. Some apps use direct connections or require a particular server certificate. YouTube video ad removal remains unverified. The proxy gives us URL and page filtering, but an ad served inside the same video stream has no separate URL to block.
