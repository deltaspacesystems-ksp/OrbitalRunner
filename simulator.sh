# Smoke-test a clean launcher. No Steam account, personal files or game data.
sdkName=iphonesimulator
triple="$(uname -m)-apple-ios17.0-simulator"
device=$(xcrun simctl list -j devices available | python3 -c '
import json,sys
all=[d for key,ds in json.load(sys.stdin)["devices"].items() if ".iOS-" in key for d in ds if d["name"].startswith("iPhone")]
d=next((d for d in all if d["name"]=="iPhone 15"),all[0])
print(d["name"],file=sys.stderr)
print(d["udid"])')
xcrun simctl boot "$device"
source steam-build.sh
xcrun --sdk "$sdkName" metal -c App/Probe.metal -o "$work/sim.air"
xcrun --sdk "$sdkName" metallib "$work/sim.air" -o "$app/Probe.metallib"
xcrun --sdk "$sdkName" clang -target "$triple" -O1 -ffp-contract=off -c fixture.c -o "$work/fixture.o"
xcrun --sdk "$sdkName" swiftc -j 4 -import-objc-header "$work/Bridge.h" "${steamFiles[@]}" "$work"/Steam/*.c.o -lz -llzma "$work/fixture.o" -parse-as-library -target "$triple" -sdk "$(xcrun --sdk "$sdkName" --show-sdk-path)" App/*.swift -o "$app/OrbitalRunner"
codesign --force -s - "$app"
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$app"
id=dev.deltaspacesystems.orbitalrunner
xcrun simctl launch "$device" "$id" --smoke-test
report="$(xcrun simctl get_app_container "$device" "$id" data)/Documents/smoke.json"
for n in {1..45}; do
  if [[ -s "$report" ]]; then break; fi
  sleep 1
done
xcrun simctl io "$device" screenshot launcher.png
test -s "$report"
cp "$report" smoke.json
cat smoke.json
python3 -c 'import json; d=json.load(open("smoke.json")); assert d["cpu"]==d["gpu"]=="pass",d'
