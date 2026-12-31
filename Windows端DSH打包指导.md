# LanDrop Windows x64 打包与普通用户验收（给 Windows 端 DSH）

**2.3.0（构建 11，onedir 目录版）**：仅用这批源码重新打包。桌面界面仍是 `http://127.0.0.1:8765/`；其他设备连接同一 TCP 端口必须使用 TLS 1.3，不再接受局域网明文 HTTP 或 PIN。首次连接须在两台设备上分别核对并确认对方的证书指纹，发现设备不等于信任设备。2.3.0 新增分片断点续传能力，常规传输可与 2.2.x 互传，不兼容 2.1 及更早版本。

构建后请用户配合实测：退出旧版，新版接收一个无敏感信息的文件（例如 `中文, test (1).txt`），从接收记录点「定位文件」，应打开所在目录并选中文件，不再弹出 explorer.exe 0xc0000142。再测试同名重命名后的第二个文件、普通接收目录按钮。手动移走测试文件后，原卡片应提示文件已移动，不应创建同名目录。若仍报错，记录具体按钮、是否选中、Windows 版本及单独按 Win+E 是否也报错；不要将未实测的项目写成通过。

目标：在 Windows 10/11 x64 上生成目录版产物 `dist\LanDrop\`（含 `LanDrop.exe` 与 `_internal\`，采用 `--onedir` 彻底规避单文件自解压导致的 `explorer.exe 0xc0000142` 问题），验证普通用户双击启动，不依赖管理员权限。仅使用可信来源的源码与依赖。**不要提权，不修改用户配置、Explorer、注册表、DLL 搜索路径、防火墙、网络类别或系统安全策略，不关闭 Defender / SmartScreen，不结束未知进程。**

## 1. 校验并解压

从发送方取得同一批的 `LanDrop-Windows-build.zip` 和 `LanDrop-Windows-build.zip.sha256`，放到同一目录。校验文件用于检测损坏，不能代替来源认证。在普通 PowerShell 中依次执行；后续命令使用同一会话。

```powershell
$ErrorActionPreference = 'Stop'
$zip = Join-Path $HOME 'Downloads\LanDrop-Windows-build.zip'  # 按实际位置修改
$checksum = (Get-Content -LiteralPath "$zip.sha256" -Raw).Trim()
if ($checksum -notmatch '^([0-9a-fA-F]{64})  LanDrop-Windows-build\.zip$') { throw '校验文件格式错误' }
$expected = $Matches[1]
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) { throw '校验失败，停止解压' }
$work = Join-Path $env:LOCALAPPDATA ('LanDropBuild-' + [guid]::NewGuid().ToString('N'))
Expand-Archive -LiteralPath $zip -DestinationPath $work
Set-Location (Join-Path $work 'LanDrop-Windows-build')
foreach ($file in 'app\server.py','app\identity.py','app\transport.py','app\relay.py','app\storage.py','app\resumable.py','app\web\index.html','assets\landrop.ico','assets\landrop_1024.png','windows\windows_gui.py','windows\version.txt','windows\打包成EXE.bat') {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "缺少 $file" }
}
```

包中还应有 `app` 的其他业务模块、Windows 启动和诊断脚本、`landrop.py`、README 和本指导。不需要 macOS/Android 工程。源码维护者可在完整仓库根目录执行 `python3 scripts/package_windows.py`，重新生成 `dist` 中的 ZIP 和校验文件。

## 2. 检查环境、打包

需官方 Python 3.12 x64（PATH 中的 `python.exe`）、可用的 venv/pip 和联网安装依赖的权限；原生窗口需 Microsoft Edge WebView2 Evergreen Runtime。缺失组件时先告知用户，不要自行安装系统组件。必须在全新解压目录构建，不复用来历不明的 `.venv-win`、构建缓存、链接或目录联接。静默 VBS 仅使用本项目 `.venv-win`，不会从当前目录搜索 `pythonw.exe`。

```powershell
python -I -c "import struct,sys,sysconfig; print(sys.version.split()[0], struct.calcsize('P')*8, sysconfig.get_platform())"
if ($LASTEXITCODE -ne 0) { throw 'Python 不可用' }
# 预期 3.12.x 64 win-amd64；指针是 8 字节，即 64 位。
& '.\windows\打包成EXE.bat' --non-interactive
if ($LASTEXITCODE -ne 0) { throw '打包失败，不使用旧产物' }
$distDir = (Resolve-Path '.\dist\LanDrop').Path
$exe = (Resolve-Path '.\dist\LanDrop\LanDrop.exe').Path
if (-not (Test-Path -LiteralPath (Join-Path $distDir '_internal') -PathType Container)) { throw '缺少 _internal 目录' }
if ((Get-Item -LiteralPath $exe).VersionInfo.FileVersion -ne '2.3.0.11') { throw '构建版本不符' }
# 验收红线：检查产物目录不得带有 Windows 低完整性标签 (Low Mandatory Level / S-1-16-4096)
$aclText = (icacls $distDir | Out-String)
if ($aclText -match 'Low Mandatory Level|S-1-16-4096') { throw '验收红线失败：dist\LanDrop 带有低完整性标签，禁止交付' }
Get-Item -LiteralPath $exe | Select-Object Name,Length
(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
```

**Low Mandatory Level (`icacls`) 验收红线**：打包脚本和上方检查均会执行 `icacls "dist\LanDrop"`。若输出出现 `Low Mandatory Level` 或 `S-1-16-4096`，说明产物继承了低完整性标签，在目标机上会导致 `.NET/pythonnet`（`Python.Runtime.Loader.Initialize`）窗口组件加载失败。**严禁交付带低完整性标签的产物**；须改在普通本地目录（非受限下载目录或沙箱目录）重新解压并打包，分发时保留完整 `LanDrop\` 目录结构（`LanDrop.exe` 与 `_internal\` 同级）。

脚本在 `.venv-win` 隔离安装 PyInstaller、pywebview 和 `cryptography>=43`，先检查依赖并创建一次临时 TLS 身份，不读取用户密钥。PyInstaller 收集 `app` 子模块、cryptography（含本机扩展）及 WebView2 后端，单独打入 `app\web`、`assets\landrop_1024.png` 和 `assets\landrop.ico`；ICO 同时用作 EXE 图标。请勿把整个工作目录、用户证书、密钥、信任记录或日志打包。默认产物未签名；遇到安全警告交由用户判断。

## 3. 隔离启动和本机只读检查

仅在用户同意且处于可信隔离网络时运行：应用会监听局域网并广播。请先正常退出已有 LanDrop；端口被占用时停止测试。以下仅对子进程指定全新临时配置目录，首次启动会生成测试身份。Windows DPAPI 仍属于当前登录账户；需要系统级隔离时使用全新普通测试账户或虚拟机。不要在真实配置上测试，也不要输出完整接口响应、网页源码或日志。

```powershell
if (Get-NetTCPConnection -State Listen -LocalPort 8765 -ErrorAction SilentlyContinue) { throw 'TCP 8765 已占用' }
if (Get-NetUDPEndpoint -LocalPort 8766 -ErrorAction SilentlyContinue) { throw 'UDP 8766 已占用' }
$testHome = Join-Path $env:TEMP ('LanDropSmoke-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testHome
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.UseShellExecute = $false
$psi.EnvironmentVariables['USERPROFILE'] = $testHome
$psi.EnvironmentVariables['HOME'] = $testHome
$psi.EnvironmentVariables['LOCALAPPDATA'] = $testHome
$psi.EnvironmentVariables['APPDATA'] = $testHome
$proc = [System.Diagnostics.Process]::Start($psi)
$deadline = (Get-Date).AddSeconds(60)
$log = Join-Path $testHome 'LanDrop\startup.log'
do {
    Start-Sleep -Milliseconds 500
    if ($proc.HasExited) { throw '测试进程已退出，请检查启动提示' }
    if ((Test-Path $log) -and (Select-String -LiteralPath $log -Pattern 'webview-ui-ready|browser-fallback' -Quiet)) { break }
} while ((Get-Date) -lt $deadline)
if (-not (Test-Path $log) -or -not (Select-String -LiteralPath $log -Pattern 'webview-ui-ready|browser-fallback' -Quiet)) { throw '未确认界面就绪，请查看对话框并正常关闭' }
@'
from http.client import HTTPConnection
from pathlib import Path
import hashlib, json, sys

def get(path):
    c = HTTPConnection('127.0.0.1', 8765, timeout=5)
    try:
        c.request('GET', path)
        r = c.getresponse()
        if r.status != 200: raise SystemExit('GET failed: ' + path)
        return r.read()
    finally:
        c.close()

info = json.loads(get('/api/info'))
if info.get('http_port') != 8765 or info.get('os') != 'Windows': raise SystemExit('Unexpected service')
if info.get('version') != '2.3.0' or not info.get('pid') or not info.get('device_id'): raise SystemExit('Unexpected version or identity')
if {'local_pin','pin','pin_enabled'} & info.keys(): raise SystemExit('Privacy check failed')
profile = Path(sys.argv[1]) / '.landrop'
if not (profile / 'identity.dpapi').is_file(): raise SystemExit('Missing protected identity')
if info.get('fingerprint') != hashlib.sha256((profile / 'identity.der').read_bytes()).hexdigest(): raise SystemExit('Certificate mismatch')
if b'__landropReady' not in get('/'): raise SystemExit('Page missing')
if not get('/icon.png').startswith(b'\x89PNG\r\n\x1a\n'): raise SystemExit('PNG missing')
print('API, identity, privacy, page and PNG: OK')
'@ | python -I - "$testHome"
if ($LASTEXITCODE -ne 0) { throw '只读检查失败' }
```

人工确认窗口显示本机指纹、界面不白屏、按钮可响应，不能仅凭 HTTP 200 判定通过。首个窗口保持开启时再次执行 `[System.Diagnostics.Process]::Start($psi)`，应提示已有实例，不启动第二个服务。需要互传时先做第 4 节，再关闭首个原生窗口；若使用浏览器，先关闭标签页，再关闭 **LanDrop 服务控制对话框**。测试失败也要正常退出。

```powershell
if (-not $proc.WaitForExit(10000)) { throw '进程未退出，请检查是否有控制对话框' }
if (Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue) { throw 'TCP 端口仍在监听' }
if (Get-NetUDPEndpoint -LocalPort 8766 -ErrorAction SilentlyContinue) { throw 'UDP 端口仍被使用' }
```

另在**全新普通测试账户或隔离虚拟机**下从资源管理器首次双击 EXE，确认非管理员可启动、关闭后可重开。若无此环境，只记录实际完成项。

## 4. 双端信任、断点续传与重启验收（需用户配合）

1. Windows 使用 2.3.0，对端分别用 2.3.0、2.2.x 复测，均使用独立测试配置。通过发现或手动添加找到对方，不能仅凭名称、IP 或发现结果自动建立信任。未信任时不应能收发文件、读取共享内容或交换剪贴板。仅从**另一台设备**检查对 Windows 局域网地址的明文 HTTP 请求不能取得页面或接口数据；不要把本机回环 HTTP 测试误作局域网验证。
2. 对照两台屏幕：A 所见的 B 指纹要逐位匹配 B 的本机指纹，B 所见的 A 指纹同理。任一不符立即停止。只在一端确认时仍应不能完成互传；双方均确认后，双向发送无敏感内容的小文件，核对 SHA-256，并复测开头的「定位文件」用例。不要在浏览器接受未知证书或把证书装进系统信任库。
3. **2.3.0 断点续传验收**：两端均使用 2.3.0，发送一个较大无敏感测试文件（建议 50MB 以上）。在传输进行到中途时主动中断（例如暂时断开网络、关闭发送端或取消任务），恢复连接后重新发送同一文件，确认能基于已接收分片续传而非从零重传，最终成功落盘且两端 SHA-256 完全一致；确认未完成的临时分片状态不会损坏已有同名文件。
4. 正常退出并按第 3 节确认释放端口；用 `$proc = [System.Diagnostics.Process]::Start($psi)` **复用同一测试目录**重开。检查新窗口和实际传输，不能拿上次日志判定；本机指纹及信任关系应保持。再在另一端更换全新测试配置（不要删除已有身份），即使 IP 和名称相同也不能继承信任。若测试撤销信任，确认撤销后再次传输被拒绝。

## 5. 白屏、权限和网络诊断

- 默认启动日志为 `%LOCALAPPDATA%\LanDrop\startup.log`。当 `%LOCALAPPDATA%` 或 `%TEMP%` 不可写时，程序会自动回退到可执行文件同级的 `LanDrop\` 目录（创建 `LocalAppData`、`Temp`、`AppData`、`Profile`、`WebView2` 子目录，设置 `LANDROP_WRITABLE_FALLBACK=1` 并将配置目录切换至 `Profile\.landrop`），并记录 `local-appdata-unavailable` 与 `config-fallback`。隔离测试看 `$log`。日志仅含阶段、时间和错误类型/代码，不应发送完整日志、用户名、目录、IP、设备名、配置、指纹或密钥。
- Windows 私钥由当前账户的 DPAPI 保护，并绑定原身份目录。不要复制、迁移或删除 `identity.der`、`identity.dpapi`，也不要替换单个文件来绕过错误。身份不匹配时应停止并核实原账户和目录，不能自动重置。
- `config-unavailable`：检查当前身份对 `%USERPROFILE%\.landrop` 的访问和配置完整性。程序停止而不重置安全设置；请用户或管理员核实权限，不自行接管目录或删除文件。`bind-failed`：端口占用或绑定失败，不会打开占用者网页。`server-not-ready`：本机接口未通过就绪检查。
- `webview-start` 后首次使用用户独立的 `WebView2` 子目录；每次界面启动限时约 30 秒（`webview-load-timeout`），`webview-ui-ready` 表示前端已初始化。若遇到 `webview-clr-load-failed`（退出码 `2`），表示 `.NET/pythonnet` 组件被 Windows 低完整性标签或安全策略拦截，程序会跳过无效的私有目录重试并直接弹窗提示重新解压到普通本地目录或取消压缩包“解除锁定”，同时保留改用默认浏览器的选项；若遇到 `webview-no-window`（退出码 `3`）或超时，会尝试临时私有目录（`webview-retry-private`），仍失败时可选择浏览器或停止服务。请核对 WebView2 运行时及目录完整性级别，不要用“以管理员身份运行”掩盖问题。
- `windows\放行防火墙.bat` 保留旧名称，**仅诊断**。默认 TCP 8765、UDP 8766；确认同一可信局域网、无访客隔离。是否调整规则由用户另行决定。不要自动点选系统放行提示。

回报：Windows/Python 版本与位数、构建退出码、相对产物路径、字节数和 SHA-256、实际窗口类型、普通用户首启/重复启动/退出、只读检查和跨设备结果。失败时只给脱敏阶段和错误类型；未验证的项目明确标为未验证。
