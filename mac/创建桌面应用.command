#!/bin/zsh
set -euo pipefail
APP_DIR="${0:A:h:h}"
APP_BUNDLE="${HOME:?}/Desktop/LanDrop.app"

[[ -x "$APP_DIR/mac/启动_LanDrop.command" ]] || { echo "未找到可执行的启动脚本。" >&2; exit 1; }
mkdir "$APP_BUNDLE" || { echo "无法创建桌面应用，请确认权限及是否已有同名应用。不会覆盖旧文件。" >&2; exit 1; }
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>LanDrop</string>
  <key>CFBundleIdentifier</key>
  <string>local.landrop.app</string>
  <key>CFBundleName</key>
  <string>LanDrop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>2.2.1</string>
  <key>CFBundleVersion</key>
  <string>9</string>
  <key>LSUIElement</key>
  <false/>
</dict>
</plist>
EOF

ln -s "$APP_DIR/mac/启动_LanDrop.command" "$APP_BUNDLE/Contents/Resources/start.command"
cat > "$APP_BUNDLE/Contents/MacOS/LanDrop" <<'EOF'
#!/bin/zsh
exec /usr/bin/open -a Terminal "${0:A:h:h}/Resources/start.command"
EOF

chmod +x "$APP_BUNDLE/Contents/MacOS/LanDrop"
echo "已创建桌面应用: $APP_BUNDLE"
echo "以后直接双击桌面上的 LanDrop.app 即可启动！"
