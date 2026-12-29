# Pinned GPL-3.0-or-later client. No third-party build scripts are executed.
upstream=206f98e7051f018801b2ee6bc741b2e9c410301a
if [ ! -d .local/Madeira/.git ]; then
  git init -q .local/Madeira
  git -C .local/Madeira remote add origin https://github.com/willfaust/Madeira.git
  git -C .local/Madeira sparse-checkout init --cone
  git -C .local/Madeira sparse-checkout set app/Madeira/SwiftSteam
  git -C .local/Madeira fetch --depth 1 --filter=blob:none origin "$upstream"
  git -C .local/Madeira checkout -q --detach FETCH_HEAD
fi
test "$(git -C .local/Madeira rev-parse HEAD)" = "$upstream"
src=.local/Madeira/app/Madeira
cp -R "$src/SwiftSteam" "$work/Steam"
cp "$src/SteamInstall.swift" "$src/SteamKeyValues.swift" "$work/Steam/"
sed -i '' 's/madeira.steam.tokens/dev.deltaspacesystems.orbitalrunner.steam.tokens/g' "$work/Steam/Auth/SteamTokenStore.swift"
# Only the pure HID -> VK method from the pinned Madeira HardwareInput.swift.
sed -n '/^enum HardwareKeyMap {$/,/^    }$/p' "$src/HardwareInput.swift" > "$work/Steam/HardwareKeyMap.swift"
grep -q 'func vk(forHIDUsage' "$work/Steam/HardwareKeyMap.swift"
echo '}' >> "$work/Steam/HardwareKeyMap.swift"
cp App/AOT.h "$work/Bridge.h"
echo '#include "Steam/lzma_shim.h"' >> "$work/Bridge.h"
steamFiles=()
while IFS= read -r file; do steamFiles+=("$file"); done < <(find "$work/Steam" -name '*.swift' ! -name SteamSignInView.swift)
for file in "$work"/Steam/*.c; do
  xcrun --sdk "${sdkName:-iphoneos}" clang -target "${triple:-arm64-apple-ios17.0}" -O2 -c "$file" -o "$file.o"
done
cp .local/Madeira/{LICENSE,COPYING,LICENSE-EXCEPTION.md,THIRD-PARTY-NOTICES.md} "$app/"
