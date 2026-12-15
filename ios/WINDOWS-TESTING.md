# Test Zen on iPhone without a Mac

Windows can generate a removable encrypted-DNS profile for a reachable Zen resolver. To install the full Zen app, use the cloud build and TestFlight. The full app contains the VPN and URL Filter controls.

## Test the DNS layer now

1. Run `zendoh` on a server your phone can reach over HTTPS with a certificate the phone already trusts. The [resolver setup](README.md#dns-server) shows how. Use only a resolver you control or trust.
2. On Windows, set `ZEN_DOH_ACCESS_TOKEN` to the same private token configured on that server. Generate the profile from PowerShell. Replace the hostname with the origin of the running server.

   ```powershell
   .\zendoh.exe profile -origin https://dns.example.net -preset ads-and-trackers -out .\Zen.mobileconfig
   ```

   If the phone needs specific bootstrap addresses, add `-server-ips` followed by a comma-separated IP list.
3. Transfer the profile privately and open it on the iPhone. In Settings, tap **Profile Downloaded** and review and install **Zen Encrypted DNS**. The profile adds a single encrypted-DNS configuration. It contains the private DNS token, so keep it out of public links and the repository. [Apple profile installation](https://support.apple.com/en-us/102400) · [Apple encrypted-DNS payload](https://developer.apple.com/documentation/devicemanagement/dnssettings)
4. Test a domain from the selected blocklist and an unrelated site. Repeat on Wi-Fi and cellular. To roll back, remove **Zen Encrypted DNS** under **Settings → General → VPN & Device Management**.

The DNS profile works independently of the app and requires no developer signing. It cannot test the VPN or app URL filter.

## Build and install the full app through TestFlight

GitHub Actions supplies the Mac. An authorized Apple Developer Program team still owns the signing and TestFlight upload. Apple requires the app identifiers and their networking capabilities to be enabled and may require additional permissions for distribution. The iPhone tester only needs the TestFlight invitation. [Apple signing capabilities](https://developer.apple.com/help/account/reference/provisioning-with-managed-capabilities) · [Apple TestFlight](https://developer.apple.com/testflight/)

1. In Apple's developer portal, register the app bundle ID and the matching `.URLFilter` extension ID, then enable their capabilities using the entitlements in the two targets. Create the app record for the main ID in App Store Connect. For the complete build, the team needs permission to sign both targets and upload to that app record. [Apple VPN review rules](https://developer.apple.com/app-store/review/guidelines/#vpn-apps)
2. In GitHub, configure the `zen-ios-testflight` environment. Set `ZEN_IOS_TEAM_ID` and `ZEN_IOS_BUNDLE_ID` as variables. Put the authorized App Store Connect team key ID, issuer ID, and multiline `.p8` content in `ASC_KEY_ID`, `ASC_ISSUER_ID`, and `ASC_PRIVATE_KEY` **as environment secrets**. Keep the key out of chat and source control. The team key must be authorized for provisioning and cloud signing as well as build upload. [Apple cloud signing](https://developer.apple.com/help/account/certificates/cloud-managed-certificates) · [Apple upload roles](https://developer.apple.com/help/app-store-connect/manage-builds/upload-builds)
3. For a beta with URL filtering, set `ZEN_IOS_PIR_HOST` and supply the matching, base64-encoded prefilter plist in `ZEN_IOS_BLOOM_FILTER_BASE64`. Both are optional for an initial DNS and VPN beta. The DNS resolver, IKEv2 gateway, and the PIR service are configured separately. [Zen service setup](README.md)
4. When ready to upload, tag a reviewed commit on the iOS branch and push only the new tag. Use a new tag for each upload.

   ```powershell
   git switch mobile/ios-network-protection
   git pull --ff-only
   git tag zen-ios-testflight-01
   git push origin refs/tags/zen-ios-testflight-01
   ```

5. After Apple processes the upload, add the build to a test group in App Store Connect and send the invitation. On the iPhone, open the invitation with TestFlight and tap **Install**. External testers may need the first build approved. Uploading a build alone does not invite anyone or release the app. [TestFlight setup](https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/)

The normal iOS CI checks the unsigned simulator build and unsigned device archive. The tag workflow is the separate signed upload path. It does not run on ordinary branch pushes.
