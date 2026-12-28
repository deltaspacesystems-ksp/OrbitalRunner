set -euo pipefail
app=Payload/OrbitalRunner.app
mkdir -p "$app"
python3 - <<'PY'
import plistlib
with open('Payload/OrbitalRunner.app/Info.plist','wb') as f:
    plistlib.dump(dict(CFBundleIdentifier='dev.deltaspacesystems.orbitalrunner',
        CFBundleName='OrbitalRunner', CFBundleDisplayName='Orbital Runner',
        CFBundleExecutable='OrbitalRunner', CFBundlePackageType='APPL',
        CFBundleInfoDictionaryVersion='6.0',CFBundleVersion='2',CFBundleShortVersionString='0.2',
        MinimumOSVersion='17.0',UIDeviceFamily=[1],LSRequiresIPhoneOS=True,
        UIFileSharingEnabled=True,LSSupportsOpeningDocumentsInPlace=True,
        UILaunchScreen={},UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait']),f)
PY
work=$(mktemp -d)
cp fixture.c "$work/fixture.c"
echo 'int main(void) { return !orbital_test(); }' > "$work/check.c"
xcrun clang -include App/AOT.h -O2 "$work/fixture.c" "$work/check.c" -o "$work/check"
"$work/check"
xcrun --sdk iphoneos clang -target arm64-apple-ios17.0 -O2 -c "$work/fixture.c" -o "$work/fixture.o"
xcrun --sdk iphoneos swiftc -import-objc-header App/AOT.h "$work/fixture.o" -O -parse-as-library -target arm64-apple-ios17.0 -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" App/*.swift -o "$app/OrbitalRunner"
plutil -lint "$app/Info.plist"
lipo "$app/OrbitalRunner" -verify_arch arm64
codesign --force -s - "$app"
codesign --verify "$app"
zip -qry OrbitalRunner.ipa Payload
unzip -t OrbitalRunner.ipa



