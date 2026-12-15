# Zen Android preview

The app imports a full-tunnel WireGuard configuration, asks Android for VPN permission, and connects to the gateway in that file. Use a gateway that supplies a Zen DNS resolver to filter ad and tracker domains across apps. The app keeps the imported configuration in memory. It requires a new import after the app process exits and only starts the VPN on request.

## Try the APK

1. Download the preview APK from [GitHub Releases](https://github.com/kynu23123/zen-desktop/releases) and drag it onto an Android Studio emulator or install it on your test Android phone.
2. Open Zen and choose **Import VPN setup**. Select the configuration from your WireGuard gateway. It must specify a single peer, both IPv4 and IPv6 addresses and default routes, and a DNS address.
3. Tap **Connect** and approve Android's VPN permission. Tap **Disconnect** to restore normal network routing.

The GitHub preview uses a developer signature. If Android refuses to update a preview signed with a different test key, uninstall the old preview first. A running gateway and your own WireGuard configuration are required for a live connection. GitHub's test gateway is temporary and its keys are unique to the test run.

## Gateway

Use a trusted WireGuard gateway with IPv4 and IPv6 forwarding and egress configured for your deployment. Advertise its private DNS address in the client configuration. Bind dnsdist to that address, allow only the VPN subnet, and forward queries over verified DNS-over-HTTPS to `zendoh`. The VPN encrypts the phone-to-gateway leg. The DNS-over-HTTPS connection from the gateway to the Zen resolver is a separate encrypted leg. The [Zen DNS server setup](../ios/README.md#dns-server) and [gateway DNS bridge example](../ios/deploy/dnsdist.conf.example) apply here. Match the listening address and ACL to the WireGuard subnet.

## Emulator checks

The Android CI boots Android 15, installs the preview APK, accepts Android's VPN permission prompt, and connects to an ephemeral Linux WireGuard peer. Test services require the tunnel's assigned source address on IPv4 and IPv6. The DNS check resolves an allowed fixture over the gateway and verifies the blocked fixture returns NXDOMAIN without reaching the upstream DNS server. The test disconnects and checks that Android leaves the VPN. The default-route probes use controlled endpoints. Production internet egress, real-phone roaming, and individual apps' ad playback require separate validation.

This build filters domains reached via Zen DNS. Apps that choose their own encrypted resolver can bypass domain filtering. An encrypted media stream shared by music and ads cannot be separated by a DNS rule. The preview has no HTTPS interception.

From a machine with the Android SDK, Java 17, and Gradle 8.13, a local build is `gradle -p android :app:assembleDebug`. The GitHub preview tag workflow publishes an APK only after the emulator checks pass.
