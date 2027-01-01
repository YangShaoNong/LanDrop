# LanDrop 项目版本与产物规范

## 1. 修 Bug / 测试迭代版本号规则（`alphaN` / `betaN` 一一对应）

在正式版（如 `3.0.2`）发布前的修 bug 与测试阶段，统一在主版本号后追加 `alpha` / `beta` 编号：

- **Agent 内部自测版本**：`<主版本号>-alphaN`（如 `3.0.2-alpha1`、`3.0.2-alpha2`、`3.0.2-alpha3`）
- **交付用户实机测试版本**：`<主版本号>-betaN`（如 `3.0.2-beta1`、`3.0.2-beta2`、`3.0.2-beta3`）
- **严格一一对应、共占序列号**：每轮内部自测递增 `N`；若某轮 `alphaN` 未交付用户测试，仍保留该编号不复用。例如内部测了 `alpha1 / alpha2 / alpha3`，仅第 1、3 轮交付用户，则用户侧版本记为 `beta1`、`beta3`（跳过 `beta2`）。
- **正式发布**：实机验收通过后，去掉 `-alphaN / -betaN` 后缀，发布正式版 `<主版本号>`（如 `3.0.2`）并打 `v3.0.2` Tag。

### 当前 `3.0.2` 编号台账
- `3.0.2-alpha1` / `3.0.2-beta1`：窄屏指纹弹窗防溢出 + 手机端液态玻璃切页动效初版
- `3.0.2-alpha2` / `3.0.2-beta2`：修复切页时 Backdrop Root 导致的毛玻璃闪烁与卡顿
- `3.0.2-alpha3` / `3.0.2-beta3`：macOS 端一体化透明标题栏（DSH 风格红绿灯融入侧边栏）+ 文件卡片隐藏 SHA-256 哈希值（后台自动校验，不匹配时弹窗提醒）
- `3.0.2-alpha4` / `3.0.2-beta4`：文件卡片「已自动完成校验」下移至进度条左下角，上方精简为单行大小与速率
- `3.0.2-alpha5` / `3.0.2-beta5`：三端传输提速（TLS 1.3 Keep-Alive 复用、TCP_NODELAY、4 MiB 分块、3 路并发上传、取消逐块 fsync）+ 安卓端空白区域左右滑切页手势
- `3.0.2-alpha6` / `3.0.2-beta6`：优化安卓端全区域左右滑动切页手势（不再限于空白区，支持卡片/气泡/顶栏滑动、方向锁防误触、避开滑块/输入框/系统边缘返回、底部玻璃滑块实时跟手）
- `3.0.2-alpha7` / `3.0.2-beta7`：提升安卓端左右滑动切页灵敏度（支持 28px 短距离轻滑与 18px 瞬时速度轻甩、优化单手弧线防误判纵滑、底部玻璃滑块跟手反馈更轻快）
- `3.0.2-alpha8` / `3.0.2-beta8`：新增安卓端跟手双页横向联动切页动效（页面位移与滑动距离正相关、滑到一半双页各显一半、零毛玻璃闪烁叶子节点平移、支持中途换向/边缘橡皮筋回弹/连续快滑）+ 支持自定义手机端共享箱目录（SAF 持久化读写、HTTPS 拉取/导入/移除与恢复默认）
- `3.0.2-alpha9` / `3.0.2-beta9`：macOS 与 Windows 桌面端同步新增液态玻璃动效（侧边栏滑动玻璃滑块、按方向错峰进场、输入框上浮、弹窗弹入、切换设备轻推过渡，零毛玻璃闪烁、不含滑动手势）
- **3.0.2 正式版（`v3.0.2`）**：已完成 `beta1`–`beta9` 全部验证并正式发布。

### 当前 `3.0.3` 编号台账
- `3.0.3-alpha1` / `3.0.3-beta1`：修复桌面端配对弹窗在对方指纹变更/已信任/加载/失败时禁用按钮仍呈亮蓝可点击外观（补齐 `.btn:disabled` 样式与弹窗内「撤销旧信任 / 撤销信任」按钮、防止并发竞态、同步在设备列表与顶栏明确提示「指纹已变」）。
- `3.0.3-alpha2` / `3.0.3-beta2`：优化桌面端（macOS / Windows）对话与设备列表逻辑——已信任设备默认常驻侧边栏（离线可见，支持侧边栏与设置页一键取消固定/重新固定，状态持久化于后端 `config.json`）、全链路为聊天与文件传输写入 `peer_id` 严格按设备隔离对话、未选设备不默认混显、新增未读消息角标、修复 Android 系统图标大小写匹配。
- `3.0.3-alpha3` / `3.0.3-beta3`：三端同步落地跨公网传输 `LanDrop-WAN-v2`——零服务器 `LDP2P-...` 口令 UDP 打洞直连（STUN + IPv6 + ECDH + ECDSA + SACK 可靠 UDP）、短口令 `LD-XXXX-XXXX` 信令与可自建 HTTPS 密文中继自动兜底（`X-Relay-Token` 可选鉴权 + Dockerfile/Caddy 部署指南）。
- `3.0.3-alpha4` / `3.0.3-beta4`：修复局域网手机→Mac 收不到消息问题——Android 端每请求显式 `Connection: close`、释放即断开 socket、`probeTrust` 排空响应体、JSON POST 显式 `setFixedLengthStreamingMode`、修复 `Wifi.onLink` 子网掩码兜底与 LAN/WAN 切换保留选中设备、消息气泡显示发送中/失败原因；Mac/桌面端响应后恢复 12s 空闲超时并记录入站连接池满/TLS 错误/401/403/400 诊断日志；P2P `bye` 双发减少残留会话。
- `3.0.3-alpha5` / `3.0.3-beta5`：修复跨公网 P2P 直连“已连接仍等待对方确认超时”问题——已建连会话收到延迟回复口令时直接复用（返回 `already_connected`、不覆盖密钥/不生成假回执）、新增 18s P2P 心跳超时淘汰与 6s 候选地址探测漫游、STUN 改为并行探测并按 `(IP, port)` 判别圆锥/对称 NAT、过滤并告警代理 TUN Fake-IP（`198.18.0.0/15`）。
- `3.0.3-alpha6` / `3.0.3-beta6`：修复 Android IPv6 优先网络下 STUN 全丢公网 IPv4、替换失效 STUN 节点并改为并行双栈探测（支持 IPv6 `XOR-MAPPED-ADDRESS` 与 macOS 内核路由探测 IPv6、过滤 TUN/ULA/IPv4-mapped）、手动打洞超时延长至 120s 并暴露 `punching`/`last_punch_error`、心跳超时放宽至 30s 并支持加密 `ping` 双向漫游确认、诊断中心对 `proxy_tun` 标黄告警。
- `3.0.3-alpha7` / `3.0.3-beta7`：用 **方案 D（可插拔 HTTPS 隧道 + 二维码/短链一步双向直连）** 与 **方案 B（Tailscale/EasyTier 等 `100.64.0.0/10` 虚拟局域网直连）** 覆盖原 UDP P2P 跨网交互——桌面端支持一键启动 `cloudflared`（`--protocol http2` 兼容 Clash TUN）或自定义外部 HTTPS 隧道地址并自动生成零依赖 SVG 二维码与分享链接；三端支持虚拟局域网 IP 识别与 Clash TUN/MagicDNS 共存提示、手动设备列表与 `landrop://` 深链直连；后端严格保持控制面仅限回环 HTTP（隧道 TLS 层返回 `403`），兼容保留旧 `app/wan.py` 供历史单测回归。
- `3.0.3-alpha8` / `3.0.3-beta8`：Android 端内置基于 CameraX 1.4.1 + ZXing 3.5.3 的原生二维码扫描器（`QrScanActivity`，支持手电筒、点击对焦、相册选图识别，无需存储权限，兼容各品牌系统与代理环境，并在「设备」页提供「扫码连接」入口）；同时修复手机端与桌面端诊断页 `.pill-badge` / `.diag-item-head` 在长标题下将「正常」等徽章挤压成竖排的问题。
- `3.0.3-alpha9` / `3.0.3-beta9`：修复 QR v7–v12 定位校正图（alignment pattern）被时序图跳过导致桌面端 `trycloudflare.com` 二维码无法扫出问题（放大桌面端二维码框至 200px，升级 Android 扫码器为 1080p + `TRY_HARDER` + `GlobalHistogramBinarizer` + 中心裁剪）；新增 1-RTT 快速隧道握手（`mode=fast` + 重放保护 + 时钟偏差 `409` 自动回退）、`/api/info` 预签 `challenge_nonce` 与 `X-LD-Next-Nonce` 随响应捎带复用；Android 端隧道全面启用 Keep-Alive 连接池、15s 连接/验证超时与 0-RTT 近期已验证 `probeTrust` 快速通道，彻底解决扫码无响应、连接慢与发消息「验证超时」。
- `3.0.3-alpha10` / `3.0.3-beta10`：修复实机日志抓到的 4 个 HTTPS 隧道 Bug（过滤 `api.trycloudflare.com` 误匹配假二维码、TTL 扩至 180s 且 `/api/tunnel/poll` 自动重建掉线会话、Nonce TTL 扩至 90s 且 Android 改为 LIFO 取最新并移除响应体重复 `next_nonce`、允许无请求体 `GET` 携带 `Transfer-Encoding` 并强制关闭连接避免 `cloudflared` 触发 `400`）；同时完善虚拟局域网（方案 B）体验——macOS 与 Android 均自动识别 EasyTier/ZeroTier 私网子网（排除 `/30` Clash TUN 与 `198.18.0.0/15` Fake-IP），并将虚拟内网/手动设备探测与校验超时放宽至 5–6s。
- `3.0.3-alpha11` / `3.0.3-beta11`：Android 端对齐桌面端 `3.0.3-beta1`/`beta2`（离线已信任设备常驻与固定/取消固定、按 `peerId` 严格隔离对话与未读角标、离线禁用输入、信任弹窗禁用/撤销/离线态）；三端同步升级富聊天与传输体验（文字气泡点击复制、图片缩略图与全屏液态玻璃灯箱预览、按设备清空对话、后台系统通知、Android 发文件夹与桌面端 `overwrite` 增量内容一致秒跳）；全面替换 Android 端 8 处原生二级菜单/对话框/文件管理器为统一液态玻璃组件（冲突策略菜单、内置相册/下载/共享箱选择器、目录选择菜单、对方未信任弹窗、系统分享接收设备抽屉、确认弹窗与图片灯箱）。
- `3.0.3-alpha12` / `3.0.3-beta12`：Android 端接入「所有文件访问」权限（API 30+ `MANAGE_EXTERNAL_STORAGE` / API 29 `READ+WRITE_EXTERNAL_STORAGE`），内置完整液态玻璃文件与文件夹管理器（覆盖发文件/发整文件夹、导入共享箱、选择接收与共享箱目录、新建文件夹及选壁纸，`Download/` 直接扫描全部下载文件），同时处处保留一键回退系统原生 SAF 文件/目录选择器；全面升级二级菜单与弹窗动效系统（顺滑进退场曲线、顶部手势条下拉关闭、弹窗弹性缩放、灯箱放大、选项错峰入场、选择器玻璃滑块与目录进出方向过渡、按钮微缩按压反馈，完整支持 `prefers-reduced-motion`）。
- `3.0.3-alpha13` / `3.0.3-beta13`：修复 Android 二级菜单与弹窗弹出时先透明再突现毛玻璃的 Backdrop Root 闪烁（全程保持 `opacity: 1`、仅动画背景透明度与纯位移/缩放，移除移动端遮罩模糊）；大幅放宽底部抽屉下滑关闭手势范围（整个上部区域与列表顶部均可跟手下拉、水平滚动避让与防误触点击拦截）；将默认文件管理器选择（应用内 / 系统原生 SAF）移至「个性与诊断」设置页免去每次弹窗；文件管理器新增时间升/降序与中文首字母 A–Z / Z–A 排序持久化；内置选择器顶部新增「最近推荐 / 搜索联想」横向条（基于 LanDrop 最近使用 LRU 与可配置常用扫描目录，默认 `Download`、`Documents`，上限 6 个，避免全盘扫描）。
- `3.0.3-alpha14` / `3.0.3-beta14`：将 Android 文件管理器排序菜单从全屏 ActionSheet 改为紧贴排序按钮的轻量内联下拉选择框（避免层级遮挡与过度弹窗），同时抬高 `#mActionSheet` 至 `z-index: 55` 防护层级；修复 CPU 渲染模式将 `.m-sheet`/`.modal-card`/`.phone-header` 等表面误设为透明的样式 bug。
- `3.0.3-alpha15` / `3.0.3-beta15`：消除 Android 文件管理器切换排序/标签/搜索时的闪烁——将 `#mPickerBody` 拆分为常驻 `#mPickerRecSlot`（推荐条不再随排序销毁重建）与 `#mPickerMainSlot`、新增 `loadPickerMedia({ silent: true })` 静默刷新避免白屏塌陷、移除已缓存缩略图重复淡入动画（仅新加载异步缩略图使用 `.thumb-fade`），并为切换排序新增列表轻滑错峰重排动画（`.picker-anim-sort`）与按钮弹性反馈（`.picker-sort-btn.bump`）。
- 后续新版本修 bug / 测试迭代从 **`3.0.3-alpha16` / `3.0.3-beta16`** 起算。

## 2. 打包产物存放规范

- 所有安装包统一按版本号分目录存放于 `dist/v<版本号>/`（例如 `dist/v3.0.2-beta2/LanDrop-Android-3.0.2-beta2.apk`），不得散落在 `dist/` 根目录。
- 二进制产物由 `.gitignore` 忽略，不提交到 Git 源码库，正式版通过 GitHub Releases 分发。
