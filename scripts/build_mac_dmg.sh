#!/bin/zsh
set -euo pipefail

ROOT="${0:A:h:h}"
DIST="$ROOT/dist"
BUILD="$ROOT/build/mac"
APP="$BUILD/LanDrop.app"
DMG_STAGE="$BUILD/dmg_stage"
VERSION="3.0.3-beta10"
BUILD_NUM="33"
DMG_DIR="$DIST/v$VERSION"
DMG_OUT="$DMG_DIR/LanDrop-macOS-$VERSION.dmg"

for dir in "$ROOT/build" "$BUILD" "$DIST" "$ROOT/app" "$ROOT/app/web" "$ROOT/assets"; do
  [[ ! -L "$dir" ]] || { echo "拒绝使用符号链接目录：$dir" >&2; exit 1; }
done
[[ ! -L "$DMG_OUT" ]] || { echo "拒绝覆盖符号链接：$DMG_OUT" >&2; exit 1; }
rm -rf -- "$APP" "$DMG_STAGE"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/backend" "$DIST" "$DMG_DIR" "$DMG_STAGE"

echo "[1/4] 编译原生 macOS GUI (Swift + WKWebView)..."
swiftc \
  -O \
  -o "$APP/Contents/MacOS/LanDrop" \
  "$ROOT/mac/LanDropApp.swift" \
  -framework Cocoa \
  -framework WebKit

echo "[2/4] 写入应用资源与 Info.plist..."
BACKEND="$APP/Contents/Resources/backend"
mkdir -p "$BACKEND/app/web" "$BACKEND/assets" "$BACKEND/frontend/styles" "$BACKEND/frontend/js"
# Ship only runtime files, never caches, backups, test identities or local settings.
for src in "$ROOT/landrop.py" "$ROOT/app/"*.py "$ROOT/app/web/index.html" "$ROOT/assets/landrop_1024.png" "$ROOT/assets/LanDrop.icns" "$ROOT/frontend/"*.html "$ROOT/frontend/styles/"*.css "$ROOT/frontend/js/"*.js; do
  [[ -f "$src" && ! -L "$src" ]] || { echo "资源缺失或为符号链接：$src" >&2; exit 1; }
  dest="$BACKEND/${src#"$ROOT/"}"
  if [[ "$src" == "$ROOT/assets/LanDrop.icns" ]]; then dest="$APP/Contents/Resources/LanDrop.icns"; fi
  install -m 644 "$src" "$dest"
done

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDisplayName</key>
  <string>LanDrop</string>
  <key>CFBundleExecutable</key>
  <string>LanDrop</string>
  <key>CFBundleIconFile</key>
  <string>LanDrop</string>
  <key>CFBundleIdentifier</key>
  <string>com.local.landrop</string>
  <key>CFBundleName</key>
  <string>LanDrop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${BUILD_NUM}</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSLocalNetworkUsageDescription</key>
  <string>LanDrop 需要访问本地网络以发现同一局域网下的 Windows / Mac 设备并传输文件。</string>
</dict>
</plist>
EOF

echo "[3/4] 进行本地 ad-hoc 签名..."
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

echo "[4/4] 打包 DMG 安装包..."
cp -R "$APP" "$DMG_STAGE/LanDrop.app"
ln -s /Applications "$DMG_STAGE/Applications"

hdiutil create \
  -volname "LanDrop" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_OUT"

echo ""
echo "打包完成！"
echo "  App : $APP"
echo "  DMG : $DMG_OUT"
ls -lh "$DMG_OUT"
