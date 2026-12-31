# LanDrop v3.0.1

本次更新重点完成了 **Android 端全新液态玻璃 UI 全面落地**，并为 **Mac / Windows / Android 三端诊断中心新增“单项警告忽略”开关**，同时补齐了 Android 正式 Release 签名配置支持。

---

## 本次更新内容（v3.0.1）

### 1. Android 端全新液态玻璃 UI（三端视觉彻底统一）
- `MainActivity.kt` 升级为系统原生 WebView 托管全新液态玻璃前端，并通过 `AndroidBridge` 直连原生 `LanDropEngine`（TLS 1.3、分块断点续传、热点双向探测、系统文件与目录选择器全部保持原生能力）。
- 新增顶部下拉设备切换抽屉 + 底部 4 栏悬浮液态玻璃 Tab（`传输 / 设备 / 共享箱 / 个性与诊断`）。
- 支持 4 套预设壁纸 + 上传本地图片、浅色 / 深色 / 跟随系统三态主题切换、GPU 液态玻璃 / 纯 CPU 软解切换，以及玻璃模糊度实时调节。

### 2. 三端诊断中心新增「忽略警告」开关
- Mac、Windows、Android 三端诊断中心中，每一条 `警告 (warn)` 项均支持单独点击 **「忽略此提醒 / 恢复提醒」**（本地持久化）。
- 当用户主动不想使用某项功能（例如不配置跨公网中继节点）时，忽略该提醒后将不再触发顶部黄色横幅或异常徽章；真正的严重错误（`error`）不可忽略，确保故障不被掩盖。

### 3. Android Release 签名配置就绪
- `android/app/build.gradle.kts` 升级至 `versionCode = 13 / 3.0.1`，新增标准 `release` Keystore 签名配置（支持本地 `android/keystore.properties` 或 CI 环境变量，私钥永不入库）。

---

## 下载说明与校验（SHA-256）

| 平台 | 文件 | 说明 |
|---|---|---|
| macOS | `LanDrop-macOS-3.0.1.dmg` | 原生 Swift + WKWebView（内置 v3 液态玻璃界面 + 诊断忽略开关） |
| Android | `LanDrop-Android-3.0.1.apk` | 全新液态玻璃 UI（覆盖安装保留原有配对记录） |
| Windows | `LanDrop-Windows-3.0.1-source-kit.zip` | 含完整源码、校验文件与 `onedir` 打包指导 |

```text
416e725bd875d64e813dda562e95183ea035f7f0e6a52084be8d2f9f85348735  LanDrop-macOS-3.0.1.dmg
af619fd7e25eaba87011fe01f667ca6e323c2966cf7d232771fe3f5fd42b7622  LanDrop-Android-3.0.1.apk
7d13ab1892cf322e1ea292c677525e5f216f2b120c53d6f1b1166e68fff4b031  LanDrop-Windows-3.0.1-source-kit.zip
```
