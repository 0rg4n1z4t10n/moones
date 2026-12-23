#!/bin/bash
# Signs (and optionally notarizes) an unsigned MoonES installer from a release.
#
# Usage: sign-pkg.sh MoonES-X.Y.Z-unsigned.pkg [OUTPUT.pkg]
#
# Environment:
#   APP_IDENTITY          codesign identity for the app (default "Developer ID Application")
#   INSTALLER_IDENTITY    productsign identity for the PKG (default "Developer ID Installer")
#   PROVISIONING_PROFILE  optional .provisionprofile to embed instead of the one in the app;
#                         it must grant com.apple.developer.endpoint-security.client
#   NOTARY_PROFILE        notarytool keychain profile; when empty, notarization is skipped
#
# The app is re-signed with the hardened runtime, a secure timestamp and the
# Endpoint Security entitlement, then repackaged so that it installs to
# /Applications, signed, notarized and stapled.
set -euo pipefail

in=${1:?usage: sign-pkg.sh UNSIGNED.pkg [OUTPUT.pkg]}
out=${2:-${in%-unsigned.pkg}.pkg}
[[ $out == "$in" ]] && out=${in%.pkg}-signed.pkg
APP_IDENTITY=${APP_IDENTITY:-Developer ID Application}
INSTALLER_IDENTITY=${INSTALLER_IDENTITY:-Developer ID Installer}
PROVISIONING_PROFILE=${PROVISIONING_PROFILE:-}
NOTARY_PROFILE=${NOTARY_PROFILE:-}
plistbuddy=/usr/libexec/PlistBuddy

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pkgutil --expand-full "$in" "$work/expanded"
component=$(find "$work/expanded" -mindepth 1 -maxdepth 1 -name '*.pkg' -type d | head -n 1)
app=$(find "$component/Payload" -mindepth 1 -maxdepth 1 -name '*.app' -type d | head -n 1)
[[ -d $app ]] || { echo "no app found in $in" >&2; exit 1; }
name=$(basename "$app" .app)
identifier=$(sed -nE 's/.*<pkg-info[^>]* identifier="([^"]+)".*/\1/p' "$component/PackageInfo" | head -n 1)
version=$(sed -nE 's/.*<pkg-info[^>]* version="([^"]+)".*/\1/p' "$component/PackageInfo" | head -n 1)

if [[ -n $PROVISIONING_PROFILE ]]; then
    cp -f "$PROVISIONING_PROFILE" "$app/Contents/embedded.provisionprofile"
fi
security cms -D -i "$app/Contents/embedded.provisionprofile" > "$work/profile.plist"
application_identifier=$("$plistbuddy" -c 'Print :Entitlements:com.apple.application-identifier' "$work/profile.plist")

cat > "$work/entitlements.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.application-identifier</key>
	<string>${application_identifier}</string>
	<key>com.apple.developer.endpoint-security.client</key>
	<true/>
</dict>
</plist>
PLIST

minimum=$("$plistbuddy" -c 'Print :LSMinimumSystemVersion' "$app/Contents/Info.plist")
for lib in "$app"/Contents/Frameworks/*.dylib; do
    codesign -f -s "$APP_IDENTITY" --timestamp -o runtime "$lib"
done
codesign -f -s "$APP_IDENTITY" --timestamp -o runtime --runtime-version "$minimum" --entitlements "$work/entitlements.plist" "$app/Contents/MacOS/$name"
codesign -f -s "$APP_IDENTITY" --timestamp -o runtime --runtime-version "$minimum" --entitlements "$work/entitlements.plist" "$app"
codesign --verify --strict --deep --verbose=2 "$app"

mkdir -p "$work/root"
ditto "$app" "$work/root/$name.app"
pkgbuild --analyze --root "$work/root" "$work/component.plist"
"$plistbuddy" -c 'Set :0:BundleIsRelocatable false' "$work/component.plist"
"$plistbuddy" -c 'Set :0:BundleIsVersionChecked false' "$work/component.plist"
pkgbuild --root "$work/root" --component-plist "$work/component.plist" --identifier "$identifier" --version "$version" --install-location /Applications "$work/component.pkg"
productbuild --identifier "$identifier" --version "$version" --package "$work/component.pkg" --sign "$INSTALLER_IDENTITY" --timestamp "$out"

if [[ -n $NOTARY_PROFILE ]]; then
    xcrun notarytool submit --keychain-profile "$NOTARY_PROFILE" --wait "$out"
    xcrun stapler staple "$out"
    spctl --assess --type install --verbose=2 "$out"
else
    echo "NOTARY_PROFILE is empty, so $out was not notarized" >&2
fi

echo "$out"
