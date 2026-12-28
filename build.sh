set -euo pipefail
app=Payload/OrbitalRunner.app
mkdir -p "$app"
python3 - <<'PY'
import plistlib
with open('Payload/OrbitalRunner.app/Info.plist','wb') as f:
    plistlib.dump(dict(CFBundleIdentifier='dev.deltaspacesystems.orbitalrunner',
        CFBundleName='OrbitalRunner', CFBundleDisplayName='Orbital Runner',
        CFBundleExecutable='OrbitalRunner', CFBundlePackageType='APPL',
        CFBundleInfoDictionaryVersion='6.0',CFBundleVersion='4',CFBundleShortVersionString='0.3.1',
        MinimumOSVersion='17.0',UIDeviceFamily=[1],LSRequiresIPhoneOS=True,
        UIFileSharingEnabled=True,LSSupportsOpeningDocumentsInPlace=True,
        UILaunchScreen={},UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait']),f)
PY
work=$(mktemp -d)
cp fixture.c "$work/fixture.c"
cp aot/check.c "$work/check.c"
xcrun clang -include App/AOT.h -O2 -ffp-contract=off "$work/fixture.c" "$work/check.c" -o "$work/check"
"$work/check"
xcrun --sdk iphoneos clang -target arm64-apple-ios17.0 -O2 -ffp-contract=off -c "$work/fixture.c" -o "$work/fixture.o"
xcrun otool -tvV "$work/fixture.o" > "$work/arm64.txt"
grep -E 'fadd[.[:space:]]' "$work/arm64.txt"
grep -E 'fmul[.[:space:]]' "$work/arm64.txt"
xcrun --sdk iphoneos swiftc -import-objc-header App/AOT.h "$work/fixture.o" -O -parse-as-library -target arm64-apple-ios17.0 -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" App/*.swift -o "$app/OrbitalRunner"
plutil -lint "$app/Info.plist"
lipo "$app/OrbitalRunner" -verify_arch arm64
codesign --force -s - "$app"
codesign --verify "$app"
zip -qry OrbitalRunner.ipa Payload
unzip -t OrbitalRunner.ipa



