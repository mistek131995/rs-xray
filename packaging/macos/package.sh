#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$(uname -m)" in
  arm64) arch=arm64 ;;
  x86_64) arch=x64 ;;
  *) exit 1 ;;
esac
bin=target/release/rsxray
lipo -verify_arch "$(uname -m)" "$bin"
version=$(cargo metadata --locked --no-deps --format-version 1 | jq -er '.packages[] | select(.name == "rsxray-ui") | .version')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/image/RsXray.app"
icons="$work/RsXray.iconset"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$icons" dist
install -m 755 "$bin" "$app/Contents/MacOS/rsxray"
sed "s/@VERSION@/$version/g" packaging/macos/Info.plist > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
for n in 16 32 128 256 512; do
  for scale in 1 2; do
    px=$((n * scale))
    suffix=""
    if [[ $scale == 2 ]]; then suffix="@2x"; fi
    sips -z "$px" "$px" crates/rsxray-ui/assets/icon.png --out "$icons/icon_${n}x${n}${suffix}.png" >/dev/null
  done
done
iconutil -c icns "$icons" -o "$app/Contents/Resources/RsXray.icns"
ln -s /Applications "$work/image/Applications"
dmg="rsxray-macos-$arch.dmg"
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  : "${NOTARY_PROFILE:?Missing notarytool keychain profile}"
  signing=()
  if [[ "${MACOS_RELEASE:-}" == tun ]]; then
    : "${HOST_PROFILE:?}" "${PROVIDER_PROFILE:?}" "${TEAM_ID:?}"
    [[ "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]
    provider="target/provider-$(uname -m)"
    ext="$app/Contents/Library/SystemExtensions/com.rsxray.RsXray.PacketTunnel.systemextension"
    mkdir -p "$ext/Contents/MacOS"
    install -m 755 "$provider/PacketTunnel" "$ext/Contents/MacOS/PacketTunnel"
    cp "$provider/ThirdParty.txt" "$app/Contents/Resources/"
    cp "$HOST_PROFILE" "$app/Contents/embedded.provisionprofile"
    cp "$PROVIDER_PROFILE" "$ext/Contents/embedded.provisionprofile"
    sed -e "s/@TEAM@/$TEAM_ID/g" -e "s/@VERSION@/$version/g" packaging/macos/provider.plist > "$ext/Contents/Info.plist"
    for item in host provider; do
      sed "s/@TEAM@/$TEAM_ID/g" "packaging/macos/$item.entitlements" > "$work/$item.entitlements"
      plutil -lint "$work/$item.entitlements"
    done
    plutil -lint "$ext/Contents/Info.plist"
    codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" --entitlements "$work/provider.entitlements" "$ext"
    codesign --verify --strict "$ext"
    signing=(--entitlements "$work/host.entitlements")
  fi
  codesign --force --timestamp --options runtime --sign "$SIGN_IDENTITY" ${signing[@]+"${signing[@]}"} "$app"
else
  codesign --force --sign - "$app"
  dmg="preview-$dmg"
fi
codesign --verify --strict --verbose "$app"
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  ditto -c -k --keepParent "$app" "$work/RsXray.zip"
  xcrun notarytool submit "$work/RsXray.zip" --keychain-profile "$NOTARY_PROFILE" ${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"} --wait
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
fi
hdiutil create -ov -format UDZO -volname RsXray -srcfolder "$work/image" "dist/$dmg"
cd dist
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign --timestamp --sign "$SIGN_IDENTITY" "$dmg"
  xcrun notarytool submit "$dmg" --keychain-profile "$NOTARY_PROFILE" ${NOTARY_KEYCHAIN:+--keychain "$NOTARY_KEYCHAIN"} --wait
  xcrun stapler staple "$dmg"
  xcrun stapler validate "$dmg"
fi
hdiutil verify "$dmg"
shasum -a 256 "$dmg" > "$dmg.sha256"
