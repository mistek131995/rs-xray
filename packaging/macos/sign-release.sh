#!/bin/bash
# Run only on an ephemeral macOS release runner.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${SIGN_IDENTITY:?}" "${TEAM_ID:?}" "${APPLE_ID:?}" "${NOTARY_PASSWORD:?}" "${P12_BASE64:?}" "${P12_PASSWORD:?}"
umask 077
work=$(mktemp -d)
keychain="$work/sign.keychain-db"
trap 'security delete-keychain "$keychain" || true; rm -rf "$work"' EXIT
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security list-keychains -d user -s "$keychain" "$HOME/Library/Keychains/login.keychain-db"
printf '%s' "$P12_BASE64" | base64 -D > "$work/cert.p12"
security import "$work/cert.p12" -P "$P12_PASSWORD" -k "$keychain" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
export NOTARY_PROFILE=rsxray-ci
export NOTARY_KEYCHAIN="$keychain"
xcrun notarytool store-credentials "$NOTARY_PROFILE" --keychain "$NOTARY_KEYCHAIN" --apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$NOTARY_PASSWORD"
if [[ "$MACOS_RELEASE" == tun ]]; then
    export HOST_PROFILE="$work/host.provisionprofile" PROVIDER_PROFILE="$work/provider.provisionprofile"
    printf '%s' "${HOST_PROFILE_BASE64:?}" | base64 -D > "$HOST_PROFILE"
    printf '%s' "${PROVIDER_PROFILE_BASE64:?}" | base64 -D > "$PROVIDER_PROFILE"
fi
bash packaging/macos/package.sh
