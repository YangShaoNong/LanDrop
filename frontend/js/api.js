/**
 * LanDrop 3.0 API Adapter Layer
 * Decouples UI completely from backend runtime:
 * - In prototype / standalone preview, automatically runs in rich Mock mode.
 * - When hosted inside Tauri 2 / local backend, talks to real loopback API.
 */

const MOCK_OWN_FP = "a4f9 8c12 7d30 5e1b 92c4 6a01 e8b3 4d77 1c50 9f2e 3b81 6d44 c0a2 7e19 5b63 8f0d";

export class LanDropAPI {
  constructor() {
    const params = new URLSearchParams(location.search);
    this.baseUrl = params.get("api") || "";
    this.mockMode = !this.baseUrl || params.get("mock") === "1";
    this.scenario = "normal"; // normal | backend_offline | perm_fallback | disk_full
    this.logs = [
      "[12:10:02] shell: Tauri 2 native window initialized in 180ms (WebView native)",
      "[12:10:02] backend: sidecar started on 127.0.0.1:8765 (version=2.3.0)",
      "[12:10:03] identity: TLS 1.3 P-256 certificate verified",
      "[12:10:03] discovery: LAN beacon + hotspot gateway probe ready",
      "[12:10:04] wan: STUN/relay probe succeeded (38ms, P2P ready)",
    ];
    this.peers = [
      {
        device_id: "win-desktop-01",
        device_name: "Windows 台式机",
        os: "Windows",
        ip: "192.168.137.1",
        port: 8765,
        mode: "lan",
        online: true,
        trusted: true,
        fingerprint: "9c31 4e0b 8a22 1f7d 5c89 3e10 7a44 b6d2 2e98 4c15 6f3a 8b71 d9e0 1a24 7c55 3f8e",
      },
      {
        device_id: "android-phone-02",
        device_name: "AAK-AN00 (Android)",
        os: "Android",
        ip: "192.168.137.88",
        port: 8765,
        mode: "lan",
        online: true,
        trusted: true,
        fingerprint: "c0e5 520f 11fc 1c02 247c addd a6b7 4fc6 c441 468a 5a33 a5cd 9072 1448 0f99 f0a2",
      },
      {
        device_id: "remote-mac-03",
        device_name: "公司 Mac mini",
        os: "Darwin",
        ip: "P2P · 38ms",
        port: 8765,
        mode: "wan",
        online: true,
        trusted: false,
        fingerprint: "7b20 9d41 3e8a 6c15 1f90 4a72 8e3b 5d06 2c49 7a11 9e68 3b04 f1d7 8a23 4c60 9e12",
      },
    ];
    this.messages = [
      {
        id: "m1",
        peer_id: "win-desktop-01",
        direction: "received",
        type: "text",
        text: "Mac 端发过来的安装包我已经收到了，等下把项目素材同步给你。",
        time: "12:04",
      },
      {
        id: "m2",
        peer_id: "win-desktop-01",
        direction: "sent",
        type: "file",
        filename: "LanDrop-2.3.0-演示视频.mov",
        size: 186 * 1024 * 1024,
        receivedBytes: 124 * 1024 * 1024,
        status: "uploading", // uploading | paused | done | error
        speedMbps: 42.6,
        etaSec: 12,
        sha256: "8b524088ff621b88",
        time: "12:08",
      },
      {
        id: "m3",
        peer_id: "win-desktop-01",
        direction: "received",
        type: "file",
        filename: "设计规范-v3.pdf",
        size: 14.2 * 1024 * 1024,
        receivedBytes: 14.2 * 1024 * 1024,
        status: "done",
        speedMbps: 58.1,
        etaSec: 0,
        sha256: "f565fdda85470be8",
        time: "12:09",
      },
    ];
    this.sharedRoots = [
      {
        id: "default-shared",
        name: "默认共享箱",
        path: "~/Downloads/LanDrop/Shared",
        removable: false,
        tree: [
          {
            name: "UI素材",
            kind: "folder",
            modified: "今天 11:40",
            children: [
              { name: "LanDrop图标.png", kind: "image", size: 412 * 1024, modified: "今天 11:40" },
              { name: "毛玻璃规范.fig", kind: "design", size: 8.6 * 1024 * 1024, modified: "昨天 19:22" },
              {
                name: "导出切图",
                kind: "folder",
                modified: "昨天 18:10",
                children: [
                  { name: "icon_1024.png", kind: "image", size: 680 * 1024, modified: "昨天 18:10" },
                  { name: "splash_dark.webp", kind: "image", size: 224 * 1024, modified: "昨天 18:08" },
                ],
              },
            ],
          },
          {
            name: "测试大文件",
            kind: "folder",
            modified: "昨天 21:15",
            children: [
              { name: "dataset_2026.tar.zst", kind: "archive", size: 512 * 1024 * 1024, modified: "昨天 21:15" },
              { name: "demo_4k.mov", kind: "video", size: 248 * 1024 * 1024, modified: "前天 16:30" },
            ],
          },
          { name: "接口协议说明.md", kind: "doc", size: 28 * 1024, modified: "今天 09:20" },
          { name: "LanDrop-2.3.0-更新简报.md", kind: "doc", size: 12 * 1024, modified: "今天 12:18" },
        ],
      },
      {
        id: "work-docs",
        name: "项目资料",
        path: "~/Documents/Projects",
        removable: true,
        tree: [
          { name: "架构设计图.pdf", kind: "doc", size: 4.3 * 1024 * 1024, modified: "今天 10:05" },
          { name: "跨公网中继草案.md", kind: "doc", size: 19 * 1024, modified: "今天 12:00" },
        ],
      },
    ];
    this.peerSharedTree = [
      {
        name: "Windows 桌面共享",
        kind: "folder",
        modified: "今天 12:05",
        children: [
          { name: "REPORT_diag.md", kind: "doc", size: 18 * 1024, modified: "今天 12:05" },
          { name: "录屏演示.mp4", kind: "video", size: 96 * 1024 * 1024, modified: "昨天 22:10" },
        ],
      },
      {
        name: "模型权重片段",
        kind: "folder",
        modified: "昨天 20:40",
        children: [
          { name: "lora_adapter.safetensors", kind: "archive", size: 320 * 1024 * 1024, modified: "昨天 20:40" },
        ],
      },
      { name: "Windows打包说明.txt", kind: "doc", size: 6 * 1024, modified: "今天 11:30" },
    ];
    this.me = {
      device_name: "Methyl's MacBook Pro",
      ip: "192.168.137.12",
      port: 8765,
      version: "2.3.0",
      download_dir: "~/Downloads/LanDrop",
      fingerprint: MOCK_OWN_FP,
    };
  }

  addLog(line) {
    const now = new Date().toTimeString().slice(0, 8);
    this.logs.unshift(`[${now}] ${line}`);
    if (this.logs.length > 60) this.logs.pop();
  }

  setScenario(name) {
    this.scenario = name;
    if (name === "backend_offline") {
      this.addLog("error: backend health check failed (ECONNREFUSED 127.0.0.1:8765)");
    } else if (name === "perm_fallback") {
      this.addLog("warn: local-appdata-unavailable PermissionError -> fallback active");
    } else if (name === "disk_full") {
      this.addLog("error: upload-init rejected 507 no_space (free=12MB)");
    } else {
      this.addLog("info: scenario switched to normal online");
    }
  }

  async getHealth() {
    if (!this.mockMode) {
      const res = await fetch(`${this.baseUrl}/api/info`, { headers: { "X-LanDrop-Local": "1" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    }
    if (this.scenario === "backend_offline") {
      throw new Error("无法连接本地后端引擎（127.0.0.1:8765 未响应）");
    }
    return { ok: true, version: this.me.version, pid: 48210, resumable_upload: true };
  }

  async getDiagnostics() {
    const render = this.renderInfo || { mode: "auto", resolved: "gpu", detail: "硬件加速可用" };
    const checks = [
      {
        id: "shell",
        title: "图形界面与渲染管线",
        status: "ok",
        detail: render.resolved === "cpu"
          ? `纯 CPU 软解模式运行中（零 GPU/驱动依赖 · ${render.detail}）`
          : `原生 WebView + 液态玻璃硬件渲染（${render.detail}）`,
      },
      {
        id: "storage",
        title: "前端本地存储",
        status: "ok",
        detail: "localStorage 读写正常，断点任务与主题偏好可持久化。",
      },
    ];

    if (this.scenario === "backend_offline") {
      checks.push(
        {
          id: "backend",
          title: "本地后端服务",
          status: "error",
          detail: "后端进程未响应（127.0.0.1:8765 连接被拒绝）。",
          fix: "建议操作：点击「重试连接」自动拉起后台引擎，或检查 8765 端口是否被其他程序占用。",
        },
        {
          id: "network",
          title: "局域网与跨公网通道",
          status: "warn",
          detail: "等待后端服务恢复后再检测网卡与中继节点。",
        }
      );
      return { overall: "error", checks, logs: this.logs };
    }

    checks.push({
      id: "backend",
      title: "本地后端服务",
      status: "ok",
      detail: "v2.3.0 运行中 · 端口 8765 · 支持 2 MiB 分块断点续传",
    });

    if (this.scenario === "perm_fallback") {
      checks.push({
        id: "fs",
        title: "目录与权限检测",
        status: "warn",
        detail: "%LOCALAPPDATA% 返回 PermissionError，已自动安全回退至应用旁路目录。",
        fix: "提示：当前传输与配对不受影响；如换目录后需重新核对一次设备指纹。",
      });
    } else if (this.scenario === "disk_full") {
      checks.push({
        id: "fs",
        title: "接收磁盘剩余空间",
        status: "error",
        detail: "接收目录所在磁盘仅剩 12 MB，已拦截新传输（HTTP 507）防止写坏文件。",
        fix: "建议操作：前往「设置」更换接收目录到剩余空间充足的磁盘。",
      });
    } else {
      checks.push({
        id: "fs",
        title: "目录与磁盘空间",
        status: "ok",
        detail: "配置目录与接收目录均可写，剩余空间 148.6 GB，文件完整性级别正常（Medium）。",
      });
    }

    checks.push(
      {
        id: "tls",
        title: "TLS 1.3 设备身份",
        status: "ok",
        detail: "P-256 设备证书与系统安全密钥库一致，已信任 2 台设备。",
      },
      {
        id: "lan",
        title: "局域网与热点发现",
        status: "ok",
        detail: "已识别 2 台局域网设备（含热点网关 192.168.137.1 双向探测）。",
      },
      {
        id: "wan",
        title: "跨公网 P2P / 中继",
        status: "ok",
        detail: "公共信令节点连通（38ms），支持 NAT 打洞与密文中继回退。",
      }
    );

    const overall = checks.some(c => c.status === "error")
      ? "error"
      : checks.some(c => c.status === "warn")
      ? "warn"
      : "ok";

    return { overall, checks, logs: this.logs };
  }
}
