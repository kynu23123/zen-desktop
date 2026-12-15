#!/usr/bin/env bash
set -euo pipefail

root="$RUNNER_TEMP/zen-android"
emulator="$ANDROID_HOME/emulator/emulator"
adb="$ANDROID_HOME/platform-tools/adb"
image="system-images;android-35;google_apis;x86_64"
export ANDROID_AVD_HOME="$root/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd --name zen-ci --package "$image" --device pixel_2 --force
test -f "$ANDROID_AVD_HOME/zen-ci.ini"
"$emulator" -avd zen-ci -port 5554 -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader \
    -accel on -cores 2 -memory 2048 >"$root/emulator.log" 2>&1 &
emulator_pid=$!
trap 'kill "$emulator_pid" 2>/dev/null || true' EXIT
export ANDROID_SERIAL=emulator-5554

booted=false
for _ in $(seq 1 100); do
    if ! kill -0 "$emulator_pid" 2>/dev/null; then
        tail -n 35 "$root/emulator.log"
        exit 1
    fi
    if [[ "$("$adb" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; then
        booted=true
        break
    fi
    sleep 3
done
if [[ "$booted" != true ]]; then
    tail -n 35 "$root/emulator.log"
    echo "Android did not finish booting." >&2
    exit 1
fi
"$adb" shell input keyevent KEYCODE_WAKEUP
"$adb" shell wm dismiss-keyguard
# The disposable emulator should use the VPN's DNS for this test.
"$adb" shell settings put global private_dns_mode off
"$adb" install -t android/app/build/outputs/apk/debug/app-debug.apk
"$adb" install -t android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
config="$(base64 -w0 "$root/client.conf")"
"$adb" shell am instrument -w -e vpn_profile "$config" \
    org.zenfork.android.test/androidx.test.runner.AndroidJUnitRunner | tee "$root/instrumentation.txt"
if ! grep -Eq '^OK \(1 test\)[[:space:]]*$' "$root/instrumentation.txt"; then
    "$adb" shell dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' || true
    exit 1
fi

[[ "$(sudo wg show zenwg latest-handshakes | awk '{ print $2 }')" -gt 0 ]]
sudo wg show zenwg transfer | awk '$2 > 0 && $3 > 0 {found=1} END{exit !found}'
grep -qx 'allowed.zen.test' "$root/upstream-queries.txt"
if grep -qx 'ads.zen.test' "$root/upstream-queries.txt"; then
    echo "Zen incorrectly forwarded a blocked query." >&2
    exit 1
fi
dig @10.64.73.1 ads.zen.test A +tries=1 +time=3 | grep -F 'status: NXDOMAIN'
printf '%s\n' "WireGuard transferred traffic in both directions. Zen blocked the ad query without sending it upstream."
