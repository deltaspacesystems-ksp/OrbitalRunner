ext="$app/PlugIns/Transfer.appex"
mkdir -p "$ext"
python3 - <<'PY'
import plistlib
from pathlib import Path
root=Path("Payload/OrbitalRunner.app")
props=plistlib.loads((root/"Info.plist").read_bytes())
widget={k:props[k] for k in ('MinimumOSVersion','CFBundleVersion','CFBundleShortVersionString','CFBundleInfoDictionaryVersion','UIDeviceFamily')}
widget.update(CFBundleName="Transfer", CFBundleDisplayName="Orbital Runner", CFBundleExecutable="Transfer",
              CFBundleIdentifier=props["CFBundleIdentifier"]+".transfer",CFBundlePackageType="XPC!",
              NSExtension={"NSExtensionPointIdentifier":"com.apple.widgetkit-extension"})
(root/"PlugIns/Transfer.appex/Info.plist").write_bytes(plistlib.dumps(widget))
PY
xcrun --sdk iphoneos swiftc -application-extension -parse-as-library -target arm64-apple-ios17.0 -sdk "$(xcrun --sdk iphoneos --show-sdk-path)" -O Activity/Widget.swift App/TransferAttributes.swift -o "$ext/Transfer"
codesign --force -s - "$ext"
codesign --force -s - "$app"
codesign --verify --deep "$app"
zip -qry OrbitalRunner-Live.ipa Payload
unzip -t OrbitalRunner-Live.ipa
