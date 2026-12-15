# Zen Android preview

1. Download the preview APK from [GitHub Releases](https://github.com/kynu23123/zen-desktop/releases) and install it on an Android emulator or a test phone.
2. Open Zen, tap **Connect**, and approve Android's VPN prompt.
3. Tap **Disconnect** to end the test.

The public preview starts a local Android VPN interface for the Zen app with one reserved test address. Other apps and ordinary internet connections continue to use the normal network. The preview requires no server or configuration file. The local test does no DNS filtering or traffic inspection.

The GitHub emulator first verifies the single-button screen and the local VPN test. It then supplies the same app with a temporary WireGuard gateway and checks that IPv4 and IPv6 traffic reaches the expected endpoints through the tunnel. The public APK has no gateway credentials. The test gateway lasts only as long as the GitHub test.

From a machine with the Android SDK, Java 17, and Gradle 8.13, use `gradle -p android :app:assembleDebug` to build the app. The GitHub prerelease publishes a debug-signed APK after the emulator checks pass. If Android refuses an update because the signature differs, uninstall the previous preview before installing this one.
