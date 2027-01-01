/**
 * LanDrop 3.0 API Adapter Layer
 * Decouples UI completely from backend runtime:
 * - Auto-detects real backend when served from 127.0.0.1/localhost, ?api=..., or Tauri shell.
 * - Falls back to rich Mock mode when ?mock=1 or on static preview servers (/api/info -> 404).
 * - Constructs frontend-side offline diagnostics when backend is unreachable so UI never crashes.
 */

const MOCK_OWN_FP = "a4f9 8c12 7d30 5e1b 92c4 6a01 e8b3 4d77 1c50 9f2e 3b81 6d44 c0a2 7e19 5b63 8f0d";
const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
const CONCURRENT_CHUNKS = 3;
const CHUNK_RETRY_DELAYS = [1000, 2000, 4000];

// FIPS 180-4 SHA-256 pure-JS streaming fallback (works in non-secure contexts and large files)
const SHA_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function hashBlocks(h, w, view) {
  for (let offset = 0; offset + 64 <= view.byteLength; offset += 64) {
    for (let i = 0; i < 16; ++i) w[i] = view.getUint32(offset + 4 * i);
    for (let i = 16; i < 64; ++i) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = (w[i - 16] + (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + w[i - 7] + (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], t = h[7];
    for (let i = 0; i < 64; ++i) {
      const u = (t + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) | 0;
      const v = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      t = g; g = f; f = e; e = (d + u) | 0; d = c; c = b; b = a; a = (u + v) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + t) | 0;
  }
}

export async function computeSHA256(blob, onProgress = null) {
  const size = blob.size || 0;
  const chunk = 1024 * 1024;
  if (size <= 4 * chunk && globalThis.crypto?.subtle) {
    try {
      const buf = await blob.arrayBuffer();
      const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
      if (onProgress) onProgress(1);
      return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    } catch {
      // Fallback to pure JS SHA-256 below
    }
  }
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  const tail = size % 64;
  const pad = new DataView(new ArrayBuffer(tail < 56 ? 64 : 128));
  for (let start = 0; start < size; start += chunk) {
    const end = Math.min(start + chunk, size);
    const buf = await blob.slice(start, end).arrayBuffer();
    if (buf.byteLength !== end - start) throw new Error("读取文件不完整");
    hashBlocks(h, w, new DataView(buf));
    if (end === size && tail) {
      new Uint8Array(pad.buffer).set(new Uint8Array(buf, buf.byteLength - tail));
    }
    if (onProgress) onProgress(size > 0 ? end / size : 1);
  }
  pad.setUint8(tail, 0x80);
  pad.setUint32(pad.byteLength - 8, Math.floor(size / 0x20000000));
  pad.setUint32(pad.byteLength - 4, (size * 8) >>> 0);
  hashBlocks(h, w, pad);
  return Array.from(h, n => (n >>> 0).toString(16).padStart(8, "0")).join("");
}

export function formatFingerprint(fp) {
  if (!fp) return "—";
  const clean = String(fp).replace(/\s+/g, "").toLowerCase();
  if (/^[a-f0-9]{64}$/.test(clean)) {
    return clean.match(/.{4}/g).join(" ");
  }
  return String(fp);
}

export function rawFingerprint(fp) {
  return String(fp || "").replace(/\s+/g, "").toLowerCase();
}

export function guessFileKind(name, kind) {
  if (kind && kind !== "file") return kind;
  const ext = String(name || "").split(".").pop().toLowerCase();
  if (["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "heic", "ico"].includes(ext)) return "image";
  if (["mp4", "mov", "mkv", "avi", "webm", "m4v"].includes(ext)) return "video";
  if (["zip", "tar", "gz", "zst", "7z", "rar", "dmg", "iso", "safetensors", "bin"].includes(ext)) return "archive";
  if (["fig", "sketch", "psd", "ai", "xd", "blend"].includes(ext)) return "design";
  if (["md", "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "json", "csv", "log"].includes(ext)) return "doc";
  return "file";
}

export function inferOsFromName(name) {
  const s = String(name || "").toLowerCase();
  if (s.includes("android") || s.includes("手机")) return "Android";
  if (/\bwindows\b|\bwin(?:10|11|32|64|nt)?\b/.test(s) && !s.includes("darwin")) return "Windows";
  return "Darwin";
}

function fmtTime(ts) {
  if (!ts) return new Date().toTimeString().slice(0, 5);
  const d = new Date(ts > 1e12 ? ts : ts * 1000);
  return d.toTimeString().slice(0, 5);
}

function fmtModified(mtime) {
  if (!mtime) return "--";
  if (typeof mtime === "string") return mtime;
  const d = new Date(mtime > 1e12 ? mtime : mtime * 1000);
  const pad = n => String(n).padStart(2, "0");
  return `${d.getMonth() + 1}/${d.getDate()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function buildTreeFromFlatFiles(files) {
  const root = [];
  for (const f of files || []) {
    const rel = String(f.rel_path || f.name || "").replace(/^\/+/, "");
    if (!rel) continue;
    const parts = rel.split("/").filter(Boolean);
    let level = root;
    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i];
      const isFile = i === parts.length - 1;
      if (isFile) {
        level.push({
          name: f.name || seg,
          rel_path: rel,
          kind: guessFileKind(f.name || seg, f.kind),
          size: Number(f.size || 0),
          modified: fmtModified(f.modified || f.mtime),
        });
      } else {
        let folder = level.find(x => x.kind === "folder" && x.name === seg);
        if (!folder) {
          folder = {
            name: seg,
            kind: "folder",
            rel_path: parts.slice(0, i + 1).join("/"),
            modified: "--",
            children: [],
          };
          level.push(folder);
        }
        level = folder.children;
      }
    }
  }
  return root;
}

function sleepWithCancel(ms, tr) {
  return new Promise(resolve => {
    const timer = setTimeout(() => {
      tr._cancelRetry = null;
      resolve();
    }, ms);
    tr._cancelRetry = () => {
      clearTimeout(timer);
      tr._cancelRetry = null;
      resolve();
    };
  });
}

export class LanDropAPI {
  constructor() {
    const params = new URLSearchParams(location.search);
    const explicitMock = params.get("mock") === "1";
    const explicitApi = (params.get("api") || "").replace(/\/+$/, "");
    const hasTauri = Boolean(typeof window !== "undefined" && (window.__TAURI__ || window.__TAURI_INTERNALS__));
    const isLocalHttp = (location.protocol === "http:" || location.protocol === "https:")
      && ["127.0.0.1", "localhost", "[::1]", "::1"].includes(location.hostname);

    this.baseUrl = "";
    this.mockMode = false;
    this._canFallbackToMock = false;

    if (explicitMock) {
      this.mockMode = true;
    } else if (explicitApi) {
      this.baseUrl = explicitApi;
      this.mockMode = false;
    } else if (hasTauri) {
      this.baseUrl = isLocalHttp ? "" : "http://127.0.0.1:8765";
      this.mockMode = false;
    } else if (isLocalHttp) {
      this.baseUrl = "";
      this.mockMode = false;
      this._canFallbackToMock = true;
    } else {
      this.mockMode = true;
    }

    this.scenario = "normal"; // Mock only: normal | backend_offline | perm_fallback | disk_full
    this.backendOffline = false;
    this.lastError = "";
    this.renderInfo = { mode: "auto", resolved: "gpu", detail: "硬件加速可用" };
    this.logs = [];
    this.peers = [];
    this.trusted = [];
    this.unpinnedPeers = new Set();
    this._peerMetaCache = new Map();
    this.localPreviewUrls = new Map();
    this.messages = [];
    this.activeTransfers = [];
    this.sharedRoots = [];
    this.peerSharedTree = [];
    this.wanStatus = {
      code: "LD-7492-K8M3",
      expires_in: 600,
      relay_url: "wss://relay.landrop.local",
      relay_ok: true,
      latency_ms: 38,
      sessions: [],
    };
    this.tunnelStatus = {
      tunnel_state: "stopped",
      tunnel_url: "",
      share_url: "",
      qr_uri: "",
      custom_url: "",
      tunnel_error: "",
      cloudflared_installed: false,
      virtual_lan_ips: [],
      manual_peers: [],
      sessions: [],
    };
    this.me = {
      device_id: "",
      device_name: "本机设备",
      ip: "127.0.0.1",
      port: 8765,
      version: "3.0.3-beta11",
      download_dir: "~/Downloads/LanDrop",
      shared_dir: "~/Downloads/LanDrop/Shared",
      fingerprint: "",
      chunk_size: DEFAULT_CHUNK_SIZE,
      resumable_upload: true,
    };

    if (this.mockMode) {
      this._initMockData();
    }
  }

  _initMockData() {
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
        url: "https://192.168.137.1:8765",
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
        url: "https://192.168.137.88:8765",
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
        url: "wan://remote-mac-03",
        mode: "wan",
        online: true,
        trusted: false,
        fingerprint: "7b20 9d41 3e8a 6c15 1f90 4a72 8e3b 5d06 2c49 7a11 9e68 3b04 f1d7 8a23 4c60 9e12",
      },
    ];
    this.trusted = this.peers
      .filter(p => p.trusted)
      .map(p => ({ device_id: p.device_id, device_name: p.device_name, fingerprint: p.fingerprint, os: p.os }));
    this.trusted.push({
      device_id: "office-mac-04",
      device_name: "实验室 MacBook",
      fingerprint: "5a71 d0e4 3c92 8b10 4e6f 92a3 7c55 1d88 6b20 3f49 8a17 5e02 4d93 7b61 2c84 9f0e",
      os: "Darwin",
    });
    try {
      const savedUnpinned = JSON.parse(localStorage.getItem("landrop-unpinned-peers") || "[]");
      if (Array.isArray(savedUnpinned)) {
        this.unpinnedPeers = new Set(savedUnpinned.filter(x => typeof x === "string"));
      }
    } catch {}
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
        status: "uploading",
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
      {
        id: "m4",
        peer_id: "android-phone-02",
        direction: "received",
        type: "text",
        text: "这是手机端发来的独立会话消息，不会和 Windows 对话混在一起。",
        time: "12:12",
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
    this.tunnelStatus = {
      tunnel_state: "stopped",
      tunnel_url: "",
      share_url: "",
      qr_uri: "",
      custom_url: "",
      tunnel_error: "",
      cloudflared_installed: false,
      virtual_lan_ips: [],
      manual_peers: [],
      sessions: [],
    };
    this.me = {
      device_id: "mock-local-mac",
      device_name: "Methyl's MacBook Pro",
      ip: "192.168.137.12",
      port: 8765,
      version: "2.3.0",
      download_dir: "~/Downloads/LanDrop",
      shared_dir: "~/Downloads/LanDrop/Shared",
      fingerprint: MOCK_OWN_FP,
      chunk_size: DEFAULT_CHUNK_SIZE,
      resumable_upload: true,
    };
  }

  addLog(line) {
    const now = new Date().toTimeString().slice(0, 8);
    this.logs.unshift(`[${now}] ${line}`);
    if (this.logs.length > 80) this.logs.pop();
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

  _fetch(path, opts = {}) {
    const headers = {
      "X-LanDrop-Local": "1",
      ...(opts.headers || {}),
    };
    return fetch(`${this.baseUrl}${path}`, {
      cache: "no-store",
      ...opts,
      headers,
    });
  }

  async _json(path, body = undefined, extraHeaders = {}, method = undefined) {
    const opts = {
      method: method || (body !== undefined ? "POST" : "GET"),
      headers: { ...extraHeaders },
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await this._fetch(path, opts);
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok || data?.ok === false) {
      const err = new Error(data?.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.code = data?.code || "";
      err.data = data;
      throw err;
    }
    return data;
  }

  getTrustedFingerprint(peer) {
    if (!peer) return "";
    const rec = this.trusted.find(t => t.device_id === peer.device_id);
    return rec ? rawFingerprint(rec.fingerprint) : "";
  }

  _relayHeaders(peer, expectedFp = "") {
    if (!peer || !peer.device_id) throw new Error("请先选择目标设备");
    const expected = rawFingerprint(expectedFp || this.getTrustedFingerprint(peer));
    if (!expected) throw new Error("请先核对并信任对方设备指纹");
    const peerUrl = peer.url || `https://${peer.ip}:${peer.port || 8765}`;
    return {
      "X-LD-Target": encodeURIComponent(peer.device_id),
      "X-LD-Url": peerUrl,
      "X-LD-Expected": expected,
    };
  }

  async init() {
    if (this.mockMode) {
      return { mockMode: true, online: true };
    }
    try {
      const res = await this._fetch("/api/info");
      if (res.status === 404 && this._canFallbackToMock) {
        this.mockMode = true;
        this._initMockData();
        this.addLog("info: static preview detected (/api/info 404), running in Mock mode");
        return { mockMode: true, online: true };
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const info = await res.json();
      this.backendOffline = false;
      this.lastError = "";
      this._applyInfo(info);
      this.addLog(`backend: connected to LanDrop v${this.me.version} (port=${this.me.port})`);

      await Promise.allSettled([
        this.getLocalConfig(),
        this.getPeers(),
        this.getHistory(),
        this.getSharedRoots(),
        this.getWanStatus(),
        this.getTunnelStatus(),
      ]);
      return { mockMode: false, online: true };
    } catch (err) {
      this.backendOffline = true;
      this.lastError = err?.message || "无法连接本地后端服务";
      this.addLog(`error: backend connection failed (${this.lastError})`);
      return { mockMode: false, online: false, error: this.lastError };
    }
  }

  _applyInfo(info) {
    if (!info) return;
    if (info.version) this.me.version = info.version;
    if (info.device_id) this.me.device_id = info.device_id;
    if (info.device_name) this.me.device_name = info.device_name;
    if (info.http_port) this.me.port = info.http_port;
    if (info.pid) this.me.pid = info.pid;
    if (info.fingerprint) this.me.fingerprint = formatFingerprint(info.fingerprint);
    if (info.chunk_size) this.me.chunk_size = Number(info.chunk_size) || DEFAULT_CHUNK_SIZE;
    if (typeof info.resumable_upload === "boolean") this.me.resumable_upload = info.resumable_upload;
    if (info.os) this.me.os = info.os;
    if (info.ip) this.me.ip = info.ip;
    else if (this.me.port && (!this.me.ip || this.me.ip === "127.0.0.1")) {
      this.me.ip = `127.0.0.1:${this.me.port}`;
    }
  }

  async getHealth() {
    if (this.mockMode) {
      if (this.scenario === "backend_offline") {
        throw new Error("无法连接本地后端引擎（127.0.0.1:8765 未响应）");
      }
      return { ok: true, version: this.me.version, pid: 48210, resumable_upload: true };
    }
    const info = await this._json("/api/info");
    this.backendOffline = false;
    this.lastError = "";
    this._applyInfo(info);
    return info;
  }

  async getLocalConfig() {
    if (this.mockMode) return this.me;
    const cfg = await this._json("/api/local-config");
    if (cfg.device_id) this.me.device_id = cfg.device_id;
    if (cfg.device_name) this.me.device_name = cfg.device_name;
    if (cfg.download_dir) this.me.download_dir = cfg.download_dir;
    if (cfg.shared_dir) this.me.shared_dir = cfg.shared_dir;
    if (cfg.fingerprint) this.me.fingerprint = formatFingerprint(cfg.fingerprint);
    if (cfg.http_port) this.me.port = cfg.http_port;
    if (cfg.ip) this.me.ip = cfg.ip;
    if (cfg.wan_relay_url) this.wanStatus.relay_url = cfg.wan_relay_url;
    if (typeof cfg.wan_relay_token_set === "boolean") this.wanStatus.relay_token_set = cfg.wan_relay_token_set;
    if (Array.isArray(cfg.unpinned_peers)) {
      this.unpinnedPeers = new Set(cfg.unpinned_peers.filter(x => typeof x === "string"));
    }
    if (Array.isArray(cfg.trusted)) {
      this.trusted = cfg.trusted.map(t => ({
        ...t,
        fingerprint: rawFingerprint(t.fingerprint),
        formatted_fp: formatFingerprint(t.fingerprint),
      }));
      this._syncPeerTrustFlags();
    }
    if (Array.isArray(cfg.shared_roots) && cfg.shared_roots.length) {
      this.sharedRoots = cfg.shared_roots.map((r, idx) => ({
        id: r.id,
        name: r.name,
        path: r.path,
        removable: typeof r.removable === "boolean" ? r.removable : idx > 0 && r.id !== "default",
      }));
    } else if (!this.sharedRoots.length && this.me.shared_dir) {
      this.sharedRoots = [{
        id: "default",
        name: "默认共享箱",
        path: this.me.shared_dir,
        removable: false,
      }];
    }
    return cfg;
  }

  _syncPeerTrustFlags() {
    const map = new Map(this.trusted.map(t => [t.device_id, rawFingerprint(t.fingerprint)]));
    for (const p of this.peers) {
      const saved = map.get(p.device_id);
      const fpRaw = rawFingerprint(p.fingerprint);
      p.fingerprintChanged = Boolean(saved && fpRaw && fpRaw !== saved);
      p.trusted = Boolean(saved && !p.fingerprintChanged);
    }
  }

  async getPeers() {
    if (this.mockMode) return this.peers;
    const data = await this._json("/api/peers");
    const rawPeers = Array.isArray(data.peers) ? data.peers : [];
    const trustMap = new Map(this.trusted.map(t => [t.device_id, rawFingerprint(t.fingerprint)]));
    this.peers = rawPeers.map(p => {
      const savedFp = trustMap.get(p.device_id);
      const fpRaw = rawFingerprint(p.fingerprint);
      const fingerprintChanged = Boolean(savedFp && fpRaw && fpRaw !== savedFp);
      const trusted = typeof p.trusted === "boolean"
        ? (p.trusted && !fingerprintChanged)
        : Boolean(savedFp && !fingerprintChanged);
      const mode = p.mode || (p.source === "wan" ? "wan" : "lan");
      const normalized = {
        ...p,
        mode,
        online: p.online !== false,
        trusted,
        fingerprintChanged,
        fingerprint: p.fingerprint ? formatFingerprint(p.fingerprint) : (savedFp ? formatFingerprint(savedFp) : ""),
        url: p.url || (p.ip ? `https://${p.ip}:${p.port || 8765}` : ""),
      };
      if (normalized.device_id) {
        this._peerMetaCache.set(normalized.device_id, {
          os: normalized.os,
          device_name: normalized.device_name,
          ip: normalized.ip,
          port: normalized.port,
        });
      }
      return normalized;
    });
    return this.peers;
  }

  isPeerPinned(deviceId) {
    return this.trusted.some(t => t.device_id === deviceId) && !this.unpinnedPeers.has(deviceId);
  }

  async setPeerPinned(deviceId, pinned) {
    const nextPinned = Boolean(pinned);
    if (this.mockMode) {
      if (nextPinned) this.unpinnedPeers.delete(deviceId);
      else this.unpinnedPeers.add(deviceId);
      try {
        localStorage.setItem("landrop-unpinned-peers", JSON.stringify(Array.from(this.unpinnedPeers)));
      } catch {}
      return { ok: true, device_id: deviceId, pinned: nextPinned, unpinned_peers: Array.from(this.unpinnedPeers) };
    }
    const res = await this._json("/api/peers/pin", { device_id: deviceId, pinned: nextPinned });
    if (Array.isArray(res.unpinned_peers)) {
      this.unpinnedPeers = new Set(res.unpinned_peers.filter(x => typeof x === "string"));
    } else if (nextPinned) {
      this.unpinnedPeers.delete(deviceId);
    } else {
      this.unpinnedPeers.add(deviceId);
    }
    return res;
  }

  getSidebarPeers() {
    const liveById = new Map();
    for (const p of this.peers) {
      if (p?.device_id) liveById.set(p.device_id, p);
    }
    const trustedIds = new Set();
    const merged = [];
    for (const t of this.trusted) {
      if (!t?.device_id) continue;
      trustedIds.add(t.device_id);
      const pinned = !this.unpinnedPeers.has(t.device_id);
      const live = liveById.get(t.device_id);
      if (live) {
        if (!pinned && live.online === false) continue;
        merged.push({ ...live, pinned, isTrustedRecord: true });
      } else if (pinned) {
        const cached = this._peerMetaCache.get(t.device_id);
        merged.push({
          device_id: t.device_id,
          device_name: cached?.device_name || t.device_name || t.device_id,
          os: cached?.os || t.os || inferOsFromName(t.device_name),
          ip: cached?.ip || "",
          port: cached?.port || 8765,
          url: "",
          mode: "lan",
          online: false,
          trusted: true,
          fingerprintChanged: false,
          fingerprint: formatFingerprint(t.fingerprint),
          pinned: true,
          isTrustedRecord: true,
        });
      }
    }
    for (const p of this.peers) {
      if (!p?.device_id || trustedIds.has(p.device_id)) continue;
      merged.push({ ...p, pinned: false, isTrustedRecord: false });
    }
    return merged.sort((a, b) => {
      if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
      const aOn = a.online !== false;
      const bOn = b.online !== false;
      if (aOn !== bOn) return aOn ? -1 : 1;
      return String(a.device_name || "").localeCompare(String(b.device_name || ""), "zh-CN");
    });
  }

  async discover() {
    if (this.mockMode) {
      this.addLog("discovery: manual LAN & hotspot scan triggered");
      return { ok: true };
    }
    const res = await this._json("/api/discover", {});
    await this.getPeers().catch(() => {});
    return res;
  }

  async getHistory() {
    if (this.mockMode) return this.messages;
    const data = await this._json("/api/history");
    const textItems = (data.messages || []).map(m => ({
      id: `txt-${m.id}`,
      rawId: m.id,
      peer_id: m.peer_id || "",
      peerName: m.sender || m.peer || "",
      direction: m.direction === "sent" ? "sent" : "received",
      type: "text",
      text: m.text || "",
      timestamp: Number(m.timestamp || 0),
      time: fmtTime(m.timestamp),
    }));
    const fileItems = (data.history || []).map(h => {
      const dir = h.direction === "sent" ? "sent" : "received";
      const fname = h.filename || h.rel_path || "file";
      const rel = h.rel_path || h.filename || "";
      const isImg = /\.(png|jpe?g|gif|webp|bmp|avif)$/i.test(fname);
      const previewUrl = isImg
        ? (dir === "sent"
            ? (this.localPreviewUrls.get(`${h.peer_id || ""}:${rel}`) || this.localPreviewUrls.get(`${h.peer_id || ""}:${fname}`) || "")
            : `${this.baseUrl}/api/preview?id=${encodeURIComponent(h.id)}`)
        : "";
      return {
        id: `file-${h.id}`,
        rawId: h.id,
        peer_id: h.peer_id || "",
        peerName: h.peer || "",
        direction: dir,
        type: "file",
        filename: fname,
        rel_path: rel,
        size: Number(h.size || 0),
        receivedBytes: Number(h.size || 0),
        status: "done",
        skipped: Boolean(h.skipped),
        speedMbps: Number(h.speed_mbps || 0),
        etaSec: 0,
        sha256: h.sha256 || "",
        previewUrl,
        timestamp: Number(h.timestamp || 0),
        time: fmtTime(h.timestamp),
      };
    });
    this.messages = [...textItems, ...fileItems].sort((a, b) => a.timestamp - b.timestamp);
    return this.messages;
  }

  async clearPeerHistory(peerId) {
    if (!peerId) return { ok: false };
    const prefix = `${peerId}:`;
    for (const [k, url] of Array.from(this.localPreviewUrls.entries())) {
      if (k.startsWith(prefix)) {
        try { URL.revokeObjectURL(url); } catch {}
        this.localPreviewUrls.delete(k);
      }
    }
    if (this.mockMode) {
      this.messages = this.messages.filter(m => m.peer_id !== peerId);
      return { ok: true };
    }
    const res = await this._json(`/api/history?peer_id=${encodeURIComponent(peerId)}`, undefined, {}, "DELETE");
    this.messages = this.messages.filter(m => m.peer_id !== peerId);
    this.activeTransfers = this.activeTransfers.filter(t => t.peer_id !== peerId || t.status === "uploading" || t.status === "paused");
    await this.getHistory().catch(() => {});
    return res;
  }

  buildOfflineDiagnostics(errMsg = "") {
    const render = this.renderInfo || { mode: "auto", resolved: "gpu", detail: "硬件加速可用" };
    let storageOk = true;
    try {
      localStorage.setItem("landrop-diag-probe", "1");
      localStorage.removeItem("landrop-diag-probe");
    } catch {
      storageOk = false;
    }
    const endpoint = this.baseUrl || location.origin || "http://127.0.0.1:8765";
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
        status: storageOk ? "ok" : "warn",
        detail: storageOk
          ? "localStorage 读写正常，主题偏好与断点记录可持久化。"
          : "localStorage 不可用，偏好设置仅本次会话生效。",
      },
      {
        id: "backend",
        title: "本地后端服务",
        status: "error",
        detail: `后端引擎未响应（${endpoint} · ${errMsg || "连接被拒绝或已退出"}）。`,
        fix: "建议操作：点击「重试连接」，确认 LanDrop 后台服务已启动且本地端口未被占用，或复制下方脱敏报告排查。",
      },
      {
        id: "network",
        title: "局域网与跨公网通道",
        status: "warn",
        detail: "等待后端服务恢复后再检测局域网网卡、热点网关与中继节点。",
      },
    ];
    return {
      overall: "error",
      checks,
      logs: this.logs.length ? this.logs : ["[offline] 无法连接本地后端服务"],
    };
  }

  async getDiagnostics() {
    const render = this.renderInfo || { mode: "auto", resolved: "gpu", detail: "硬件加速可用" };
    const shellCheck = {
      id: "shell",
      title: "图形界面与渲染管线",
      status: "ok",
      detail: render.resolved === "cpu"
        ? `纯 CPU 软解模式运行中（零 GPU/驱动依赖 · ${render.detail}）`
        : `原生 WebView + 液态玻璃硬件渲染（${render.detail}）`,
    };

    if (!this.mockMode) {
      try {
        const res = await this._fetch("/api/diagnostics");
        if (res.status === 404) {
          // Graceful fallback if backend is older and doesn't expose /api/diagnostics yet
          const info = await this.getHealth();
          const checks = [
            shellCheck,
            {
              id: "backend",
              title: "本地后端服务",
              status: "ok",
              detail: `v${info.version || this.me.version} 运行中 · 端口 ${info.http_port || this.me.port} · ${info.resumable_upload ? "支持分块断点续传" : "标准传输"}`,
            },
          ];
          return { overall: "ok", checks, logs: this.logs };
        }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        this.backendOffline = false;
        this.lastError = "";
        const checks = Array.isArray(data.checks) ? [...data.checks] : [];
        if (!checks.some(c => c.id === "shell")) {
          checks.unshift(shellCheck);
        }
        const mergedLogs = [
          ...(Array.isArray(data.logs) ? data.logs : []),
          ...this.logs,
        ].slice(0, 100);
        const overall = data.overall || (
          checks.some(c => c.status === "error") ? "error"
            : checks.some(c => c.status === "warn") ? "warn" : "ok"
        );
        return { overall, checks, logs: mergedLogs };
      } catch (err) {
        this.backendOffline = true;
        this.lastError = err?.message || "无法连接本地后端服务";
        this.addLog(`error: /api/diagnostics failed (${this.lastError})`);
        return this.buildOfflineDiagnostics(this.lastError);
      }
    }

    // Mock mode diagnostics
    const checks = [
      shellCheck,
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

  // Pairing & Trust
  async inspectPeer(peer) {
    if (this.mockMode) {
      return {
        ok: true,
        device_id: peer.device_id,
        fingerprint: rawFingerprint(peer.fingerprint),
        trusted: peer.trusted,
        changed: false,
      };
    }
    return await this._json("/api/inspect", {
      device_id: peer.device_id,
      url: peer.url,
    });
  }

  async trustPeer(peer, fingerprint) {
    if (this.mockMode) {
      peer.trusted = true;
      peer.fingerprintChanged = false;
      if (!this.trusted.some(t => t.device_id === peer.device_id)) {
        this.trusted.push({
          device_id: peer.device_id,
          device_name: peer.device_name,
          fingerprint: rawFingerprint(peer.fingerprint),
          os: peer.os,
        });
      }
      return { ok: true };
    }
    const res = await this._json("/api/trust", {
      device_id: peer.device_id,
      url: peer.url,
      fingerprint: rawFingerprint(fingerprint),
    });
    await this.getLocalConfig().catch(() => {});
    await this.getPeers().catch(() => {});
    return res;
  }

  async revokePeer(deviceId) {
    if (this.mockMode) {
      const p = this.peers.find(x => x.device_id === deviceId);
      if (p) {
        p.trusted = false;
        p.fingerprintChanged = false;
      }
      this.trusted = this.trusted.filter(t => t.device_id !== deviceId);
      this.unpinnedPeers.delete(deviceId);
      try {
        localStorage.setItem("landrop-unpinned-peers", JSON.stringify(Array.from(this.unpinnedPeers)));
      } catch {}
      return { ok: true };
    }
    const res = await this._json("/api/revoke", { device_id: deviceId });
    this.unpinnedPeers.delete(deviceId);
    await this.getLocalConfig().catch(() => {});
    await this.getPeers().catch(() => {});
    return res;
  }

  // Clipboard / Text messaging
  async sendClipboard(peer, text) {
    if (this.mockMode) {
      this.messages.push({
        id: "m" + Date.now(),
        peer_id: peer.device_id,
        direction: "sent",
        type: "text",
        text,
        time: fmtTime(),
      });
      return { ok: true };
    }
    const headers = this._relayHeaders(peer);
    await this._json("/api/relay/clipboard", { text }, headers);
    await this._json("/api/clipboard", {
      text,
      sender: this.me.device_name,
      peer_id: peer.device_id,
      peer: peer.device_name,
      direction: "sent",
    }).catch(() => {});
    await this.getHistory().catch(() => {});
    return { ok: true };
  }

  // Resumable file upload (2.3.0 chunked with 404 fallback to 2.2 single-stream)
  _uploadChunkXHR(peer, expected, uploadId, chunkIndex, chunkSha, blob, onProgress, tr) {
    return new Promise((resolve, reject) => {
      let headers;
      try {
        headers = this._relayHeaders(peer, expected);
      } catch (err) {
        err.noRetry = true;
        return reject(err);
      }
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${this.baseUrl}/api/relay/upload-chunk`, true);
      xhr.setRequestHeader("X-LanDrop-Local", "1");
      for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
      xhr.setRequestHeader("X-Upload-Id", uploadId);
      xhr.setRequestHeader("X-Chunk-Index", String(chunkIndex));
      xhr.setRequestHeader("X-Chunk-SHA256", chunkSha);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = e => {
        if (tr.cancelled || tr.paused) return;
        if (e.lengthComputable && onProgress) onProgress(Math.min(e.loaded, blob.size));
      };
      const cleanup = () => {
        if (tr._xhrs) tr._xhrs.delete(xhr);
        if (tr._xhr === xhr) tr._xhr = null;
      };
      xhr.onload = () => {
        cleanup();
        let data = null;
        try { data = JSON.parse(xhr.responseText); } catch {}
        if (xhr.status >= 200 && xhr.status < 300 && data?.ok) {
          resolve(data);
        } else {
          const msg = xhr.status === 507
            ? (data?.error || "接收端磁盘空间不足 (HTTP 507)")
            : (data?.error || `分块上传失败 (HTTP ${xhr.status})`);
          const err = new Error(msg);
          err.status = xhr.status;
          if ([401, 403, 404, 507].includes(xhr.status)) err.noRetry = true;
          reject(err);
        }
      };
      xhr.onerror = xhr.ontimeout = () => {
        cleanup();
        const err = new Error("网络抖动，分块传输中断");
        err.status = 0;
        reject(err);
      };
      xhr.onabort = () => {
        cleanup();
        const err = new Error(tr.paused ? "已暂停" : "已取消");
        err.aborted = true;
        err.noRetry = true;
        reject(err);
      };
      if (!tr._xhrs) tr._xhrs = new Set();
      tr._xhrs.add(xhr);
      tr._xhr = xhr;
      xhr.send(blob);
    });
  }

  _uploadLegacyXHR(peer, expected, file, relPath, digest, onUpdate, tr) {
    return new Promise((resolve, reject) => {
      let headers;
      try {
        headers = this._relayHeaders(peer, expected);
      } catch (err) {
        return reject(err);
      }
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${this.baseUrl}/api/relay/upload`, true);
      xhr.setRequestHeader("X-LanDrop-Local", "1");
      for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
      xhr.setRequestHeader("X-Filename", encodeURIComponent(file.name));
      xhr.setRequestHeader("X-Relative-Path", encodeURIComponent(relPath));
      xhr.setRequestHeader("X-Sender", encodeURIComponent(this.me.device_name || "LanDrop"));
      xhr.setRequestHeader("X-Content-SHA256", digest);
      const start = performance.now();
      xhr.upload.onprogress = e => {
        if (!e.lengthComputable || tr.cancelled) return;
        const elapsed = Math.max((performance.now() - start) / 1000, 0.05);
        tr.receivedBytes = Math.min(file.size, e.loaded);
        tr.speedMbps = Number((e.loaded / 1048576 / elapsed).toFixed(1));
        tr.etaSec = tr.speedMbps > 0 ? Math.max(1, Math.round((file.size - tr.receivedBytes) / (tr.speedMbps * 1048576))) : 0;
        onUpdate?.();
      };
      xhr.onload = () => {
        let data = null;
        try { data = JSON.parse(xhr.responseText); } catch {}
        if (xhr.status < 200 || xhr.status >= 300 || !data?.ok) {
          reject(new Error(data?.error || `上传失败 (HTTP ${xhr.status})`));
        } else if (data.sha256 && String(data.sha256).toLowerCase() !== digest) {
          reject(new Error("对方返回的 SHA-256 校验不一致"));
        } else {
          const elapsed = Math.max((performance.now() - start) / 1000, 0.05);
          resolve(file.size / 1048576 / elapsed);
        }
      };
      xhr.onerror = xhr.onabort = xhr.ontimeout = () => reject(new Error("传输中断，请检查对方设备"));
      tr._xhr = xhr;
      xhr.send(file);
    });
  }

  async uploadFile(peer, file, relPath, conflict = "rename", onUpdate = null, existingTr = null) {
    const cleanRel = relPath || file.name;
    const expected = this.getTrustedFingerprint(peer);
    if (!expected) {
      throw new Error("请先核对并信任对方设备指纹");
    }

    let previewUrl = existingTr?.previewUrl || "";
    if (!previewUrl && file && (String(file.type || "").startsWith("image/") || /\.(png|jpe?g|gif|webp|bmp|avif)$/i.test(file.name))) {
      try {
        if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
          previewUrl = URL.createObjectURL(file);
          this.localPreviewUrls.set(`${peer.device_id}:${cleanRel}`, previewUrl);
          this.localPreviewUrls.set(`${peer.device_id}:${file.name}`, previewUrl);
        }
      } catch {}
    }

    const tr = existingTr || {
      id: "up-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7),
      peer_id: peer.device_id,
      peerName: peer.device_name,
      peer,
      expected,
      file,
      direction: "sent",
      type: "file",
      filename: file.name,
      rel_path: cleanRel,
      size: file.size || 0,
      receivedBytes: 0,
      status: "uploading",
      speedMbps: 0,
      etaSec: 0,
      sha256: "计算中",
      fullSha256: "",
      uploadId: "",
      legacy: false,
      paused: false,
      cancelled: false,
      error: "",
      conflict,
      previewUrl,
      time: fmtTime(),
      _isLive: true,
    };

    tr.peer = peer;
    tr.expected = expected;
    tr.conflict = conflict;
    tr.paused = false;
    tr.cancelled = false;
    tr.status = "uploading";
    tr.error = "";

    if (!existingTr) {
      this.activeTransfers.push(tr);
    }
    onUpdate?.();

    try {
      let digest = tr.fullSha256;
      if (!digest) {
        digest = await computeSHA256(file, ratio => {
          if (tr.cancelled || tr.paused) return;
          tr.sha256 = `计算中 ${Math.round(ratio * 100)}%`;
          onUpdate?.();
        });
        tr.fullSha256 = digest;
        tr.sha256 = digest.slice(0, 16);
        onUpdate?.();
      }
      if (tr.cancelled || tr.paused) return tr;

      const relayHeaders = this._relayHeaders(peer, expected);
      const initRes = await this._fetch("/api/relay/upload-init", {
        method: "POST",
        headers: { ...relayHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          rel_path: cleanRel,
          filename: file.name,
          size: file.size,
          sha256: digest,
          chunk_size: peer.mode === "wan" ? 256 * 1024 : (this.me.chunk_size || DEFAULT_CHUNK_SIZE),
          conflict,
        }),
      });
      let initData = null;
      try { initData = await initRes.json(); } catch {}
      if (tr.cancelled || tr.paused) return tr;

      let speedMbps = 0;
      let skipped = false;

      if (initRes.status === 404) {
        // Auto-fallback to legacy single-stream upload
        tr.legacy = true;
        speedMbps = await this._uploadLegacyXHR(peer, expected, file, cleanRel, digest, onUpdate, tr);
        tr.receivedBytes = file.size;
      } else if (initRes.status === 507) {
        throw new Error(initData?.error || "接收端磁盘空间不足 (HTTP 507)");
      } else if (!initRes.ok || !initData?.ok) {
        throw new Error(initData?.error || `初始化上传失败 (HTTP ${initRes.status})`);
      } else if (initData.skipped) {
        skipped = true;
        tr.receivedBytes = file.size;
      } else {
        const uploadId = initData.upload_id;
        const chunkSize = Number(initData.chunk_size) || DEFAULT_CHUNK_SIZE;
        const totalChunks = typeof initData.total_chunks === "number"
          ? initData.total_chunks
          : (file.size > 0 ? Math.ceil(file.size / chunkSize) : 0);
        const receivedSet = new Set((initData.received_chunks || []).map(Number));
        let completedBytes = typeof initData.received_bytes === "number" ? initData.received_bytes : 0;
        if (!completedBytes && receivedSet.size > 0) {
          for (const idx of receivedSet) {
            const s = idx * chunkSize;
            if (s < file.size) completedBytes += Math.min(chunkSize, file.size - s);
          }
        }
        tr.uploadId = uploadId;
        tr.receivedBytes = completedBytes;
        onUpdate?.();

        const sessionStart = performance.now();
        const initialBytes = completedBytes;
        const pendingChunks = [];
        for (let idx = 0; idx < totalChunks; idx++) {
          if (!receivedSet.has(idx)) pendingChunks.push(idx);
        }
        const inFlightBytes = new Map();
        let cursor = 0;
        let fatalErr = null;
        const updateProgress = () => {
          let flying = 0;
          for (const v of inFlightBytes.values()) flying += v;
          const cur = Math.min(file.size, completedBytes + flying);
          const dt = Math.max((performance.now() - sessionStart) / 1000, 0.05);
          const bps = Math.max(0, cur - initialBytes) / dt;
          tr.receivedBytes = cur;
          tr.speedMbps = Number((bps / 1048576).toFixed(1));
          tr.etaSec = bps > 0 && cur < file.size ? Math.max(1, Math.round((file.size - cur) / bps)) : 0;
          onUpdate?.();
        };

        const runWorker = async () => {
          while (!fatalErr && !tr.cancelled && !tr.paused) {
            const pos = cursor++;
            if (pos >= pendingChunks.length) return;
            const idx = pendingChunks[pos];
            const start = idx * chunkSize;
            const end = Math.min(start + chunkSize, file.size);
            const slice = file.slice(start, end);
            const chunkSha = await computeSHA256(slice);
            if (fatalErr || tr.cancelled || tr.paused) return;

            let chunkOk = false;
            for (let attempt = 0; attempt <= CHUNK_RETRY_DELAYS.length; attempt++) {
              try {
                inFlightBytes.set(idx, 0);
                await this._uploadChunkXHR(
                  peer, expected, uploadId, idx, chunkSha, slice,
                  loaded => {
                    inFlightBytes.set(idx, loaded);
                    updateProgress();
                  },
                  tr
                );
                inFlightBytes.delete(idx);
                completedBytes = Math.min(file.size, completedBytes + slice.size);
                updateProgress();
                chunkOk = true;
                break;
              } catch (err) {
                inFlightBytes.delete(idx);
                if (tr.cancelled || tr.paused) return;
                if (err.noRetry || attempt >= CHUNK_RETRY_DELAYS.length) {
                  fatalErr = err;
                  if (tr._xhrs) for (const x of Array.from(tr._xhrs)) x.abort();
                  return;
                }
                await sleepWithCancel(CHUNK_RETRY_DELAYS[attempt], tr);
                if (fatalErr || tr.cancelled || tr.paused) return;
              }
            }
            if (!chunkOk && !fatalErr && !tr.cancelled && !tr.paused) {
              fatalErr = new Error("分块上传失败");
              return;
            }
          }
        };

        const maxWorkers = peer.mode === "wan" ? 1 : CONCURRENT_CHUNKS;
        const workerCount = Math.min(maxWorkers, pendingChunks.length);
        if (workerCount > 0) {
          await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
        }
        if (tr.cancelled || tr.paused) return tr;
        if (fatalErr) throw fatalErr;

        if (tr.cancelled || tr.paused) return tr;
        const completeData = await this._json(
          "/api/relay/upload-complete",
          { upload_id: uploadId },
          this._relayHeaders(peer, expected)
        );
        if (!completeData.skipped && completeData.sha256 && String(completeData.sha256).toLowerCase() !== digest) {
          throw new Error("对方返回的 SHA-256 校验不一致");
        }
        skipped = Boolean(completeData.skipped);
        const elapsed = Math.max((performance.now() - sessionStart) / 1000, 0.05);
        speedMbps = Math.max(0, completedBytes - initialBytes) / 1048576 / elapsed;
      }

      if (tr.cancelled || tr.paused) return tr;
      tr.status = "done";
      tr.receivedBytes = file.size;
      tr.etaSec = 0;
      tr.skipped = skipped;
      await this._json("/api/history/record", {
        direction: "sent",
        filename: file.name,
        rel_path: cleanRel,
        size: file.size,
        peer: peer.device_name,
        peer_id: peer.device_id,
        speed_mbps: Number(speedMbps.toFixed(2)) || 0,
        sha256: digest,
      }).catch(() => {});

      this.activeTransfers = this.activeTransfers.filter(x => x.id !== tr.id);
      await this.getHistory().catch(() => {});
      onUpdate?.();
      return tr;
    } catch (err) {
      if (tr.cancelled || tr.paused) return tr;
      tr.status = "error";
      tr.error = err?.message || "传输失败";
      this.addLog(`transfer: error ${file.name}: ${tr.error}`);
      onUpdate?.();
      throw err;
    }
  }

  pauseTransfer(id) {
    const tr = this.activeTransfers.find(x => x.id === id);
    if (!tr || tr.legacy) return false;
    tr.paused = true;
    tr.status = "paused";
    if (tr._cancelRetry) tr._cancelRetry();
    if (tr._xhrs) for (const x of Array.from(tr._xhrs)) x.abort();
    if (tr._xhr) tr._xhr.abort();
    this.addLog(`transfer: paused ${tr.filename}`);
    return true;
  }

  async resumeTransfer(id, peer, conflict, onUpdate) {
    const tr = this.activeTransfers.find(x => x.id === id);
    if (!tr || !tr.file) return false;
    await this.uploadFile(peer || tr.peer, tr.file, tr.rel_path, conflict || tr.conflict, onUpdate, tr);
    return true;
  }

  async cancelTransfer(id) {
    const tr = this.activeTransfers.find(x => x.id === id);
    if (!tr) return false;
    tr.cancelled = true;
    tr.paused = false;
    if (tr._cancelRetry) tr._cancelRetry();
    if (tr._xhrs) for (const x of Array.from(tr._xhrs)) x.abort();
    if (tr._xhr) tr._xhr.abort();
    this.activeTransfers = this.activeTransfers.filter(x => x.id !== id);
    if (!this.mockMode && tr.uploadId && tr.peer) {
      try {
        await this._json(
          "/api/relay/upload-cancel",
          { upload_id: tr.uploadId },
          this._relayHeaders(tr.peer, tr.expected)
        );
      } catch {}
    }
    this.addLog(`transfer: canceled ${tr.filename}`);
    return true;
  }

  // Shared Box (Local multi-root & tree + Peer shared)
  async getSharedRoots() {
    if (this.mockMode) return this.sharedRoots;
    try {
      const data = await this._json("/api/shared-roots");
      const list = Array.isArray(data.roots) ? data.roots : (Array.isArray(data.shared_roots) ? data.shared_roots : (Array.isArray(data) ? data : []));
      if (list.length) {
        this.sharedRoots = list.map((r, idx) => ({
          id: r.id,
          name: r.name,
          path: r.path,
          removable: typeof r.removable === "boolean" ? r.removable : (idx > 0 && r.id !== "default"),
        }));
      }
    } catch {
      if (!this.sharedRoots.length && this.me.shared_dir) {
        this.sharedRoots = [{ id: "default", name: "默认共享箱", path: this.me.shared_dir, removable: false }];
      }
    }
    return this.sharedRoots;
  }

  async addSharedRoot(name, path) {
    if (this.mockMode) {
      const newRoot = {
        id: "custom-" + Date.now(),
        name: name || path.split(/[\\/]/).filter(Boolean).pop() || "自定义目录",
        path,
        removable: true,
        tree: [{ name: "示例文件.txt", kind: "doc", size: 4096, modified: "刚刚" }],
      };
      this.sharedRoots.push(newRoot);
      return newRoot;
    }
    const data = await this._json("/api/shared-roots", { name, path });
    await this.getSharedRoots();
    return data.root || this.sharedRoots[this.sharedRoots.length - 1];
  }

  async removeSharedRoot(id) {
    if (this.mockMode) {
      this.sharedRoots = this.sharedRoots.filter(r => r.id !== id);
      return { ok: true };
    }
    const data = await this._json("/api/shared-roots", { id }, {}, "DELETE");
    await this.getSharedRoots();
    return data;
  }

  async getLocalSharedTree(rootId, relPath = "") {
    if (this.mockMode) {
      const root = this.sharedRoots.find(r => r.id === rootId) || this.sharedRoots[0];
      let list = root ? (root.tree || []) : [];
      for (const seg of relPath.split("/").filter(Boolean)) {
        const next = list.find(i => i.kind === "folder" && i.name === seg);
        if (!next) { list = []; break; }
        list = next.children || [];
      }
      return { items: list, root_path: root?.path || "" };
    }
    const qs = new URLSearchParams();
    if (rootId) qs.set("root_id", rootId);
    if (relPath) qs.set("path", relPath);
    const data = await this._json(`/api/shared/tree?${qs.toString()}`);
    const items = (data.items || []).map(it => ({
      ...it,
      kind: it.kind === "folder" || it.kind === "dir" ? "folder" : guessFileKind(it.name, it.kind),
      modified: fmtModified(it.modified || it.mtime),
    }));
    return { items, root_path: data.root_path || "" };
  }

  async getPeerShared(peer) {
    if (this.mockMode) return this.peerSharedTree;
    const headers = this._relayHeaders(peer);
    const data = await this._json("/api/relay/shared", undefined, headers);
    if (Array.isArray(data.tree)) {
      this.peerSharedTree = data.tree;
    } else if (Array.isArray(data.files)) {
      this.peerSharedTree = buildTreeFromFlatFiles(data.files);
    } else if (Array.isArray(data.items)) {
      this.peerSharedTree = data.items;
    } else {
      this.peerSharedTree = [];
    }
    return this.peerSharedTree;
  }

  async pullPeerShared(peer, relPath) {
    if (this.mockMode) return { ok: true };
    const headers = this._relayHeaders(peer);
    const data = await this._json("/api/relay/pull-shared", { rel_path: relPath }, headers);
    await this.getHistory().catch(() => {});
    return data;
  }

  // Cross-Internet (WAN) APIs
  async getWanStatus() {
    if (this.mockMode) return this.wanStatus;
    try {
      const data = await this._json("/api/wan/status");
      this.wanStatus = { ...this.wanStatus, ...data };
      return this.wanStatus;
    } catch {
      return this.wanStatus;
    }
  }

  async refreshWanCode() {
    if (this.mockMode) {
      const rand = Math.random().toString(36).slice(2, 6).toUpperCase();
      const num = Math.floor(1000 + Math.random() * 9000);
      this.wanStatus.code = `LD-${num}-${rand}`;
      this.wanStatus.expires_in = 600;
      return this.wanStatus;
    }
    const data = await this._json("/api/wan/code", {});
    this.wanStatus = { ...this.wanStatus, ...data };
    return this.wanStatus;
  }

  async connectWan(code) {
    if (this.mockMode) {
      this.addLog(`wan: P2P session requested for code ${code}`);
      return { ok: true };
    }
    const data = await this._json("/api/wan/connect", { code });
    await Promise.allSettled([this.getPeers(), this.getWanStatus()]);
    return data;
  }

  async probeWan() {
    if (this.mockMode) {
      this.wanStatus.nat_type = "cone";
      this.wanStatus.stun_ok = true;
      this.wanStatus.public_endpoints = ["203.0.113.10:51234"];
      return this.wanStatus;
    }
    const data = await this._json("/api/wan/probe", {});
    this.wanStatus = { ...this.wanStatus, ...data };
    return this.wanStatus;
  }

  async createP2PInvite() {
    if (this.mockMode) {
      const ticket = "LDP2P-MOCK-" + Math.random().toString(36).slice(2, 12).toUpperCase();
      this.wanStatus.last_invite_ticket = ticket;
      return { ok: true, ticket, nat_type: "cone", endpoints: ["203.0.113.10:51234"] };
    }
    const data = await this._json("/api/wan/p2p/invite", {});
    if (data.status) this.wanStatus = { ...this.wanStatus, ...data.status };
    return data;
  }

  async connectP2PTicket(ticket) {
    if (this.mockMode) {
      this.addLog("wan: mock P2P ticket punch requested");
      return { ok: true, stage: "reply", reply_ticket: "LDP2P-REPLY-MOCK" };
    }
    const data = await this._json("/api/wan/p2p/connect", { ticket });
    if (data.status) this.wanStatus = { ...this.wanStatus, ...data.status };
    await this.getPeers().catch(() => {});
    return data;
  }

  async disconnectWan(deviceId) {
    if (this.mockMode) return { ok: true };
    const data = await this._json("/api/wan/disconnect", { device_id: deviceId });
    if (data.status) this.wanStatus = { ...this.wanStatus, ...data.status };
    await this.getPeers().catch(() => {});
    return data;
  }

  async saveWanRelay(relayUrl, relayToken = undefined) {
    if (this.mockMode) {
      this.wanStatus.relay_url = relayUrl;
      this.wanStatus.relay_ok = Boolean(relayUrl);
      this.wanStatus.latency_ms = relayUrl ? 38 : 0;
      return this.wanStatus;
    }
    const payload = { relay_url: relayUrl };
    if (relayToken !== undefined && relayToken !== "") payload.relay_token = relayToken;
    const data = await this._json("/api/wan/relay", payload);
    this.wanStatus = { ...this.wanStatus, ...data };
    return this.wanStatus;
  }

  // Scheme D (HTTPS Tunnel) & Scheme B (Virtual LAN / Manual Peers)
  async getTunnelStatus() {
    if (this.mockMode) return this.tunnelStatus;
    try {
      const data = await this._json("/api/tunnel/status");
      this.tunnelStatus = { ...this.tunnelStatus, ...data };
      return this.tunnelStatus;
    } catch {
      return this.tunnelStatus;
    }
  }

  async startTunnel() {
    if (this.mockMode) {
      this.tunnelStatus = {
        ...this.tunnelStatus,
        tunnel_state: "running",
        tunnel_url: "https://mock-demo.trycloudflare.com",
        share_url: "https://mock-demo.trycloudflare.com#ld=" + MOCK_OWN_FP.replaceAll(" ", ""),
        qr_uri: "landrop://connect?u=" + encodeURIComponent("https://mock-demo.trycloudflare.com") + "&f=" + MOCK_OWN_FP.replaceAll(" ", ""),
      };
      return this.tunnelStatus;
    }
    const data = await this._json("/api/tunnel/start", {});
    this.tunnelStatus = { ...this.tunnelStatus, ...data };
    return this.tunnelStatus;
  }

  async stopTunnel() {
    if (this.mockMode) {
      this.tunnelStatus = { ...this.tunnelStatus, tunnel_state: "stopped", tunnel_url: "", share_url: "", qr_uri: "" };
      return this.tunnelStatus;
    }
    const data = await this._json("/api/tunnel/stop", {});
    this.tunnelStatus = { ...this.tunnelStatus, ...data };
    return this.tunnelStatus;
  }

  async saveCustomTunnel(customUrl) {
    if (this.mockMode) {
      this.tunnelStatus.custom_url = customUrl;
      return this.tunnelStatus;
    }
    const data = await this._json("/api/tunnel/custom", { custom_url: customUrl });
    this.tunnelStatus = { ...this.tunnelStatus, ...data };
    return this.tunnelStatus;
  }

  async connectTunnel(link) {
    if (this.mockMode) return { ok: true };
    const data = await this._json("/api/tunnel/connect", { url: link });
    if (data.status) this.tunnelStatus = { ...this.tunnelStatus, ...data.status };
    await this.getPeers().catch(() => {});
    return data;
  }

  async disconnectTunnel(deviceId) {
    if (this.mockMode) return { ok: true };
    const data = await this._json("/api/tunnel/disconnect", { device_id: deviceId });
    if (data.status) this.tunnelStatus = { ...this.tunnelStatus, ...data.status };
    await this.getPeers().catch(() => {});
    return data;
  }

  async addManualPeer(address) {
    if (this.mockMode) return { ok: true };
    const data = await this._json("/api/peers/manual", { address });
    await Promise.allSettled([this.getPeers(), this.getTunnelStatus()]);
    return data;
  }

  async removeManualPeer(address) {
    if (this.mockMode) return { ok: true };
    const data = await this._json("/api/peers/manual", { address }, {}, "DELETE");
    await Promise.allSettled([this.getPeers(), this.getTunnelStatus()]);
    return data;
  }

  // Settings & System Actions
  async saveSettings({ device_name, download_dir }) {
    if (this.mockMode) {
      if (device_name) this.me.device_name = device_name;
      if (download_dir) this.me.download_dir = download_dir;
      return { ok: true };
    }
    const payload = {};
    if (device_name) payload.device_name = device_name;
    if (download_dir) payload.download_dir = download_dir;
    const data = await this._json("/api/settings", payload);
    if (data.config) {
      if (data.config.device_name) this.me.device_name = data.config.device_name;
      if (data.config.download_dir) this.me.download_dir = data.config.download_dir;
    } else {
      if (device_name) this.me.device_name = device_name;
      if (download_dir) this.me.download_dir = download_dir;
    }
    return data;
  }

  async openFolder(kind = "downloads", relPath = "", rootId = "") {
    if (this.mockMode) return { ok: true };
    const body = { kind, rel_path: relPath };
    if (rootId) body.root_id = rootId;
    return await this._json("/api/open-folder", body);
  }
}
