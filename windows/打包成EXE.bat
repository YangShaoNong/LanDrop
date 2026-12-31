@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0.." || exit /b 1
set "PY=.venv-win\Scripts\python.exe"
for %%P in (python.exe) do set "BASE=%%~$PATH:P"
if not defined BASE goto :badpython
"%BASE%" -I -c "import sys,struct,sysconfig; sys.exit(0 if sys.version_info[:2]==(3,12) and struct.calcsize('P')*8==64 and sysconfig.get_platform()=='win-amd64' else 1)" || goto :badpython
"%BASE%" -I -c "from pathlib import Path; import sys; sys.exit(any(p.is_symlink() or p.is_junction() for p in map(Path, ['.venv-win','build','dist','LanDrop.spec'])))" || goto :failed
"%BASE%" -I -m venv .venv-win || goto :failed
"%PY%" -I -m pip install "pyinstaller>=6.11,<7" "pywebview>=5.3,<7" "cryptography>=43" || goto :failed
"%PY%" -I -m pip check || goto :failed
"%PY%" -I -c "import sys, webview; sys.path.insert(0,'.'); import app.server, app.discovery, app.storage, app.transport, app.relay, app.resumable; from app.identity import Identity; Identity.ephemeral()" || goto :failed
"%PY%" -I -m PyInstaller --noconfirm --clean --onedir --windowed ^
  --name LanDrop --paths . --icon "assets\landrop.ico" ^
  --version-file "windows\version.txt" ^
  --collect-submodules app --collect-all cryptography ^
  --hidden-import webview.platforms.edgechromium --hidden-import webview.platforms.winforms ^
  --add-data "app\web\index.html;app\web" ^
  --add-data "frontend;frontend" ^
  --add-data "assets\landrop_1024.png;assets" ^
  --add-data "assets\landrop.ico;assets" ^
  "windows\windows_gui.py" || goto :failed
if not exist "dist\LanDrop\LanDrop.exe" goto :failed
if not exist "dist\LanDrop\_internal" goto :failed
icacls "dist\LanDrop" | findstr /i /c:"Low Mandatory Level" /c:"S-1-16-4096" >nul && (
  echo.
  echo ========================================================================
  echo [警告] 检测到 dist\LanDrop 带有 Windows 低完整性标签 (Low Mandatory Level / S-1-16-4096)！
  echo [警告] 请勿交付带低完整性标签的产物！请改在普通本地目录重新打包。
  echo ========================================================================
  echo.
)
echo [完成] dist\LanDrop\LanDrop.exe
popd
if /i not "%~1"=="--non-interactive" pause
exit /b 0
:badpython
echo [错误] 请在 PATH 中配置 Python 3.12 Windows x64。
:failed
echo [错误] 打包未完成，请检查上方报错。
popd
if /i not "%~1"=="--non-interactive" pause
exit /b 1
