# LanDrop 3.0.2 · Mac / Windows / Android 跨设备安全快传

所有互传设备必须一起升级到 2.2。局域网传输只接受 TLS 1.3；桌面界面仅通过回环地址访问本机服务。设备名称、地址、证书指纹等发现信息并不保密。旧版 PIN 不再生效，不会自动授予旧设备信任。

首次在两端分别选择对方，打开「配对设备」，逐组对照另一端设置里的本机 TLS 指纹，确认一致后各自信任一次。后续身份不变时自动认证，不要只凭名称或 IP 信任。设置中可撤销信任；重装丢失身份或密钥变更时，须先确认原因再重新配对。桌面私钥用 macOS 钥匙串或 Windows DPAPI 保护，手机使用 Android Keystore。不要复制用户配置和密钥到其他设备。

连接 Windows 热点后，手机和 Mac 会探测网关，Windows 收到发现请求后可对同子网来源的 8765 端口做反向核对。仅发现不代表已经信任。若看不到对方，先确认两端版本，刷新或手动输入对方界面当前的 IPv4:8765。热点隔离或防火墙阻止 TCP 时仍须解决网络问题。传输失败请核实接收记录再重试，避免重复发送。

采用 **液态玻璃 UI** 风格的跨平台安全文件互传工具，支持 **macOS 原生窗口（DMG 安装包）**、**Windows 桌面端（onedir 目录版 / Tauri 2）** 与 **Android 手机端**。

## 界面与功能

- **液态玻璃 UI 与三端动效**：前后端分离设计，通透液态玻璃悬浮岛、扁平线性图标、浅色 / 深色 / 跟随系统主题、自定义壁纸与纯 CPU 软解兼容模式；macOS 采用一体化透明标题栏（红绿灯融入侧边栏），桌面端配备侧边栏滑动玻璃滑块、按方向错峰进场与弹窗弹入动画（无毛玻璃闪烁）；Android 端支持双页跟手横向联动切页、全区域高敏单手手势与边缘防误触。
- **内置应用内诊断中心**：独立于后端的实时自检与脱敏日志面板，每条警告支持单独忽略与恢复提醒，报错留在应用内即可快速定位。
- **高速分块断点续传 & 静默校验**：默认 `4 MiB` 分块 + 3 路并发上传 + TLS 1.3 Keep-Alive 长连接复用，接收端无锁并行读取与取消逐块 `fsync`；文件卡片隐藏冗长哈希，改为后台静默 SHA-256 校验并在异常时弹窗提醒。
- **拖拽直传文件 & 整个文件夹**：把文件或文件夹直接拖到窗口任意位置即可触发模糊遮罩并发送，保留完整目录结构；同名文件支持自动重命名 / 跳过 / 覆盖。
- **文本 / 命令 / 链接快传**：底部输入框 `Enter` 发送、`Shift+Enter` 换行，收到后一键复制。
- **自动发现 + 手动连接**：同一局域网 UDP 广播自动互见；被防火墙拦截时可点击「＋ 手动连接」输入对方 `IP:8765`。
- **双向共享箱（支持自定义目录）**：已互信设备可浏览并拉取共享目录的文件；桌面端与 Android 端均支持自定义共享箱目录与接收目录。请只把要共享的内容放入该目录。

## 安装与打包

### macOS（已打包好 DMG）
- 安装包位置：`dist/v3.0.2/LanDrop-macOS-3.0.2.dmg`
- 需要本机 Python 3.10+ 和 cryptography 43+。如缺少依赖，可用 `python3 -m venv "$HOME/.landrop-venv"` 后执行 `"$HOME/.landrop-venv/bin/python3" -m pip install 'cryptography>=43'`。先退出旧版，再打开 DMG，将 **LanDrop.app** 拖入 **Applications**。
- 首次打开若 macOS 提示“无法验证开发者”，右键应用选择「打开」或在「系统设置 → 隐私与安全性」中点击「仍要打开」即可（因为是本地 ad-hoc 签名）。
- 重新构建 DMG：运行 `scripts/build_mac_dmg.sh`（使用原生 Swift + Cocoa + `WKWebView` 编译）。

### Windows（打包成 EXE）
> 本机为 macOS，未安装 Wine / mingw-w64 / Docker，因此无法在此直接交叉编译出 Windows `.exe`。已为你准备好完整的 Windows GUI 入口、图标与一键打包脚本：

1. 使用本版源码包与配套校验文件，按《Windows端DSH打包指导.md》校验后解压到新目录。
2. 使用 Python 3.12 x64、WebView2 Runtime，普通用户双击 **`windows/打包成EXE.bat`** 生成 **`dist\LanDrop.exe`**。
3. 先退出旧版，再以普通用户运行。白屏可查 `%LOCALAPPDATA%\LanDrop\startup.log`。热点已通无需修改防火墙。
4. 也可以把仓库推送到 GitHub，直接运行自带的 **`.github/workflows/build-windows.yml`** 在云端自动构建 `LanDrop.exe`。

### Android 手机端（WebView 液态玻璃前端 + 原生 Kotlin 引擎）
- 安装包：`dist/v3.0.2/LanDrop-Android-3.0.2.apk`（Android 10 及以上，已配置 Release Keystore 签名支持）。
- 手机端托管全新液态玻璃前端并直连原生 `LanDropEngine`（TCP 8765 / UDP 8766，TLS 1.3、分块断点续传、热点双向探测全部原生运行）。
- 支持双页跟手横向联动切页、顶部下拉设备切换抽屉、多选文件和图片、文本消息、系统「分享 → LanDrop」、自定义壁纸与纯 CPU 软解模式、设备指纹验证、通知前台服务。
- 接收的文件默认保存到手机 `Download/LanDrop`，共享箱默认使用应用内目录；在「共享箱」Tab 中均可通过系统文件夹选择器自定义目录或一键恢复默认。
- 工程目录：`android/`。构建命令（需要 JDK 17+ 与 Android SDK 35）：
  `cd android && JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home" ./gradlew :app:assembleDebug`

## 常用脚本说明

- `dist/v3.0.2/` — 正式版按版本号归档的三端安装包目录（`LanDrop-macOS-3.0.2.dmg`、`LanDrop-Android-3.0.2.apk`、`LanDrop-Windows-3.0.2-source-kit.zip`）
- `scripts/build_mac_dmg.sh` — macOS 原生 App 与 DMG 重建脚本
- `scripts/generate_icons.py` — 生成 `assets/LanDrop.icns` 与 `assets/landrop.ico`
- `windows/windows_gui.py` — Windows 原生桌面窗口入口（WebView2 + 降级无边框窗口）
- `windows/打包成EXE.bat` — Windows 一键打包成单文件 `LanDrop.exe`
- `windows/放行防火墙.bat` — 只读网络诊断，不修改防火墙规则
- `tests/test_landrop.py` — 自动化端到端测试（`python3 tests/test_landrop.py`）
