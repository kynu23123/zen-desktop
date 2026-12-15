#!/usr/bin/env bash
set -euo pipefail

: "${RUNNER_TEMP:?Run on a GitHub-hosted macOS runner}"
: "${GITHUB_RUN_NUMBER:?Missing workflow build number}"
: "${GITHUB_RUN_ATTEMPT:?Missing workflow attempt number}"
: "${ZEN_IOS_TEAM_ID:?Set ZEN_IOS_TEAM_ID in the TestFlight environment}"
: "${ZEN_IOS_BUNDLE_ID:?Set ZEN_IOS_BUNDLE_ID in the TestFlight environment}"
: "${ASC_KEY_ID:?Set ASC_KEY_ID in the TestFlight environment}"
: "${ASC_ISSUER_ID:?Set ASC_ISSUER_ID in the TestFlight environment}"
: "${ASC_PRIVATE_KEY:?Set ASC_PRIVATE_KEY in the TestFlight environment}"

[[ "$ZEN_IOS_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || { echo "Invalid Apple developer team ID" >&2; exit 1; }
[[ "$ZEN_IOS_BUNDLE_ID" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || { echo "Invalid iOS bundle ID" >&2; exit 1; }

scratch="$(mktemp -d "$RUNNER_TEMP/zen-testflight.XXXXXX")"
key="$scratch/connect-api-key.p8"
trap 'rm -f -- "$key"' EXIT
umask 077
printf '%s\n' "$ASC_PRIVATE_KEY" > "$key"
unset ASC_PRIVATE_KEY

pir_host="${ZEN_IOS_PIR_HOST:-pir.example.invalid}"
if [[ -n "${ZEN_IOS_BLOOM_FILTER_BASE64:-}" || -n "${ZEN_IOS_PIR_HOST:-}" ]]; then
    [[ -n "${ZEN_IOS_BLOOM_FILTER_BASE64:-}" && -n "${ZEN_IOS_PIR_HOST:-}" ]] || {
        echo "Set the PIR hostname and matching Bloom filter together" >&2
        exit 1
    }
    [[ "$pir_host" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || { echo "Invalid PIR hostname" >&2; exit 1; }
    bloom="ios/ZenURLFilter/FilterData/bloom_filter.plist"
    printf '%s' "$ZEN_IOS_BLOOM_FILTER_BASE64" | base64 -D > "$bloom"
    plutil -lint "$bloom"
fi
unset ZEN_IOS_BLOOM_FILTER_BASE64

auth=(-allowProvisioningUpdates -authenticationKeyPath "$key"
      -authenticationKeyID "$ASC_KEY_ID" -authenticationKeyIssuerID "$ASC_ISSUER_ID")
archive="$scratch/ZenMobile.xcarchive"
xcodebuild -project ios/ZenMobile.xcodeproj -scheme ZenMobile -configuration Release \
    -destination 'generic/platform=iOS' -archivePath "$archive" "${auth[@]}" \
    DEVELOPMENT_TEAM="$ZEN_IOS_TEAM_ID" ZEN_BUNDLE_ID="$ZEN_IOS_BUNDLE_ID" \
    ZEN_PIR_HOST="$pir_host" CURRENT_PROJECT_VERSION="$GITHUB_RUN_NUMBER.$GITHUB_RUN_ATTEMPT" archive

cat > "$scratch/ExportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>app-store-connect</string>
    <key>destination</key><string>upload</string>
    <key>signingStyle</key><string>automatic</string>
    <key>teamID</key><string>$ZEN_IOS_TEAM_ID</string>
    <key>manageAppVersionAndBuildNumber</key><false/>
</dict>
</plist>
EOF
xcodebuild -exportArchive -archivePath "$archive" -exportPath "$scratch/export" \
    -exportOptionsPlist "$scratch/ExportOptions.plist" "${auth[@]}"
