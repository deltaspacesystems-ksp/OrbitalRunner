set -euo pipefail
app=Payload/OrbitalRunner.app
mkdir -p "$app"
python3 - <<'PY'
import plistlib
with open('Payload/OrbitalRunner.app/Info.plist','wb') as f:
    plistlib.dump(dict(CFBundleIdentifier='dev.deltaspacesystems.orbitalrunner',
        CFBundleName='OrbitalRunner', CFBundleDisplayName='Orbital Runner',
        CFBundleExecutable='OrbitalRunner', CFBundlePackageType='APPL',
        CFBundleInfoDictionaryVersion='6.0',CFBundleVersion='11',CFBundleShortVersionString='0.8.2',NSSupportsLiveActivities=True,
        MinimumOSVersion='17.0',UIDeviceFamily=[1],LSRequiresIPhoneOS=True,
        UIFileSharingEnabled=True,LSSupportsOpeningDocumentsInPlace=True,
        UILaunchScreen={},UISupportedInterfaceOrientations=['UIInterfaceOrientationPortrait']),f)
PY
work=$(mktemp -d)
if [[ "${SIMULATOR:-0}" == 1 ]]; then
  source simulator.sh
  exit 0
fi
cp fixture.c "$work/fixture.c"
cp aot/check.c "$work/check.c"
xcrun clang -include App/AOT.h -O2 -ffp-contract=off "$work/fixture.c" "$work/check.c" -o "$work/check"
"$work/check"
xcrun --sdk iphoneos clang -target arm64-apple-ios17.0 -O2 -ffp-contract=off -c "$work/fixture.c" -o "$work/fixture.o"
xcrun otool -tvV "$work/fixture.o" > "$work/arm64.txt"
grep -E 'fadd[.[:space:]]' "$work/arm64.txt"
grep -E 'fmul[.[:space:]]' "$work/arm64.txt"
for sdk in iphoneos macosx; do
  xcrun --sdk "$sdk" metal -c App/Probe.metal -o "$work/$sdk.air"
  xcrun --sdk "$sdk" metallib "$work/$sdk.air" -o "$work/$sdk.metallib"
done
cp "$work/iphoneos.metallib" "$app/Probe.metallib"
xcrun clang -O2 -ffp-contract=off -c "$work/fixture.c" -o "$work/mac.o"
xcrun swiftc -parse-as-library -import-objc-header App/AOT.h "$work/mac.o" App/Probe.swift aot/MetalCheck.swift -o "$work/macprobe"
"$work/macprobe" "$work/macosx.metallib"
source steam-build.sh
xcrun --sdk iphoneos swiftc -j 4 -import-objc-header "$work/Bridge.h" "${steamFiles[@]}" "$work"/Steam/*.c.o -lz -llzma "$work/fixture.o" -O -parse-as-library -target arm64-apple-ios17.0 -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" App/*.swift -o "$app/OrbitalRunner"
plutil -lint "$app/Info.plist"
lipo "$app/OrbitalRunner" -verify_arch arm64
codesign --force -s - "$app"
codesign --verify "$app"
zip -qry OrbitalRunner.ipa Payload
unzip -t OrbitalRunner.ipa





source widget.sh
