import { LanDropAPI, formatFingerprint } from "./api.js";
import { buildSanitizedReport, renderDiagnostics } from "./diagnostics.js";
import { ICONS, fileIconSvg, osIconSvg } from "./icons.js";
import { renderQrSvg } from "./qr.js";

const api = new LanDropAPI();

const WALLPAPER_PRESETS = [
  {
    id: "default",
    name: "默认弥散",
    tone: "auto",
    css: "",
    cpuLight: { sidebar: "rgba(241, 246, 255, 0.72)", surface: "rgba(246, 249, 255, 0.64)" },
    cpuDark: { sidebar: "rgba(15, 35, 54, 0.72)", surface: "rgba(16, 38, 58, 0.62)" },
    bubbleLight: {
      me: "rgba(59, 130, 246, 0.22)", meBorder: "rgba(96, 165, 250, 0.56)", meText: "#0f2557", meSub: "#1e3a7a",
      peer: "rgba(255, 255, 255, 0.46)", peerBorder: "rgba(255, 255, 255, 0.80)", peerText: "#0b1220", peerSub: "#273449",
    },
    bubbleDark: {
      me: "rgba(56, 189, 248, 0.24)", meBorder: "rgba(125, 211, 252, 0.54)", meText: "#ffffff", meSub: "rgba(235, 247, 255, 0.90)",
      peer: "rgba(14, 34, 54, 0.44)", peerBorder: "rgba(255, 255, 255, 0.30)", peerText: "#ffffff", peerSub: "rgba(232, 243, 255, 0.86)",
    },
  },
  {
    id: "aurora",
    name: "极光青紫",
    tone: "dark",
    css: "radial-gradient(circle at 12% 18%, #38bdf8 0%, transparent 46%), radial-gradient(circle at 86% 24%, #818cf8 0%, transparent 45%), radial-gradient(circle at 55% 88%, #34d399 0%, transparent 50%), linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%)",
    cpuDark: { sidebar: "rgba(17, 28, 54, 0.68)", surface: "rgba(20, 32, 60, 0.58)" },
    bubbleDark: {
      me: "rgba(45, 212, 191, 0.22)", meBorder: "rgba(94, 234, 212, 0.52)", meText: "#ffffff", meSub: "rgba(224, 255, 250, 0.90)",
      peer: "rgba(18, 24, 56, 0.44)", peerBorder: "rgba(165, 180, 252, 0.34)", peerText: "#ffffff", peerSub: "rgba(228, 236, 255, 0.88)",
    },
  },
  {
    id: "mist",
    name: "晨雾蓝韵",
    tone: "light",
    css: "radial-gradient(circle at 20% 25%, #93c5fd 0%, transparent 52%), radial-gradient(circle at 80% 75%, #c4b5fd 0%, transparent 50%), linear-gradient(135deg, #eff6ff 0%, #e0e7ff 100%)",
    cpuLight: { sidebar: "rgba(244, 248, 255, 0.74)", surface: "rgba(248, 251, 255, 0.66)" },
    bubbleLight: {
      me: "rgba(99, 102, 241, 0.18)", meBorder: "rgba(129, 140, 248, 0.52)", meText: "#1e1b4b", meSub: "#312e81",
      peer: "rgba(255, 255, 255, 0.46)", peerBorder: "rgba(255, 255, 255, 0.82)", peerText: "#0f172a", peerSub: "#334155",
    },
  },
  {
    id: "sunset",
    name: "暖日余晖",
    tone: "light",
    css: "radial-gradient(circle at 22% 20%, #fda4af 0%, transparent 48%), radial-gradient(circle at 82% 25%, #fcd34d 0%, transparent 46%), radial-gradient(circle at 55% 88%, #c084fc 0%, transparent 50%), linear-gradient(135deg, #fff1f2 0%, #fef3c7 100%)",
    cpuLight: { sidebar: "rgba(255, 248, 245, 0.72)", surface: "rgba(255, 250, 248, 0.64)" },
    bubbleLight: {
      me: "rgba(244, 114, 182, 0.20)", meBorder: "rgba(244, 114, 182, 0.52)", meText: "#4c1d2e", meSub: "#702440",
      peer: "rgba(255, 251, 247, 0.50)", peerBorder: "rgba(255, 255, 255, 0.84)", peerText: "#291815", peerSub: "#573933",
    },
  },
  {
    id: "ocean",
    name: "深海星夜",
    tone: "dark",
    css: "radial-gradient(circle at 25% 20%, #0284c7 0%, transparent 46%), radial-gradient(circle at 80% 80%, #4f46e5 0%, transparent 48%), linear-gradient(135deg, #090d16 0%, #0f172a 100%)",
    cpuDark: { sidebar: "rgba(13, 25, 44, 0.70)", surface: "rgba(15, 30, 52, 0.60)" },
    bubbleDark: {
      me: "rgba(59, 130, 246, 0.28)", meBorder: "rgba(147, 197, 253, 0.52)", meText: "#ffffff", meSub: "rgba(232, 244, 255, 0.90)",
      peer: "rgba(12, 24, 44, 0.48)", peerBorder: "rgba(255, 255, 255, 0.28)", peerText: "#ffffff", peerSub: "rgba(226, 238, 255, 0.86)",
    },
  },
];

const state = {
  view: "transfer",
  selectedPeerId: null,
  unreadByPeer: new Map(),
  seenHistoryIds: new Set(),
  historySeeded: false,
  themeMode: localStorage.getItem("landrop-theme-mode") || "auto",
  conflict: localStorage.getItem("landrop-conflict-policy") || "rename",
  bgPreset: localStorage.getItem("landrop-bg-preset") || "default",
  bgCustomData: localStorage.getItem("landrop-bg-custom") || "",
  renderMode: localStorage.getItem("landrop-render-mode") || "auto", // auto | gpu | cpu
  glassAlpha: Number(localStorage.getItem("landrop-glass-alpha") ?? 22),
  glassBlur: Number(localStorage.getItem("landrop-glass-blur") ?? 18),
  bgScrim: Number(localStorage.getItem("landrop-bg-scrim") ?? 6),
  finder: {
    source: "peer", // peer | local
    rootId: api.sharedRoots[0]?.id || "default",
    path: [],
    layout: localStorage.getItem("landrop-finder-layout") || "grid",
    query: "",
    liveItems: null,
    liveRootPath: "",
    loading: false,
    error: "",
  },
  pairingSession: null,
  lastDiag: null,
  alertedIntegrityIds: new Set(),
};

function isIntegrityError(msg) {
  const s = String(msg || "").toLowerCase();
  return /sha-?256|checksum|hash|integrity|corrupt|mismatch|校验|哈希|不一致|损坏/.test(s);
}

function showIntegrityAlert(filename, detail) {
  const modal = $("integrityModal");
  if (!modal) return;
  $("integrityDesc").textContent = `后台自动校验发现「${filename || "未知文件"}」的 SHA-256 哈希不一致，文件可能在传输过程中损坏。建议删除该文件并重新传输。`;
  $("integrityDetail").textContent = String(detail || "SHA-256 校验未通过");
  modal.classList.add("show");
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function isImageName(name) {
  return /\.(png|jpe?g|gif|webp|bmp|avif)$/i.test(String(name || ""));
}

let lightboxRevealRel = "";
function openLightbox(src, title, revealRelPath = "") {
  const modal = $("imgLightbox");
  const img = $("lightboxImg");
  if (!modal || !img || !src) return;
  img.src = src;
  const nameEl = $("lightboxName");
  if (nameEl) nameEl.textContent = title || "";
  lightboxRevealRel = revealRelPath || "";
  const revBtn = $("btnLightboxReveal");
  if (revBtn) revBtn.style.display = lightboxRevealRel ? "" : "none";
  modal.classList.add("show");
}

function closeLightbox() {
  const modal = $("imgLightbox");
  if (modal) modal.classList.remove("show");
  const img = $("lightboxImg");
  if (img) img.removeAttribute("src");
  lightboxRevealRel = "";
}

let confirmCallback = null;
function openConfirmModal({ title = "确认操作", desc = "", okText = "确认", onConfirm = null }) {
  const modal = $("confirmModal");
  if (!modal) {
    if (typeof onConfirm === "function") onConfirm();
    return;
  }
  const t = $("confirmTitle");
  const d = $("confirmDesc");
  const ok = $("btnOkConfirm");
  if (t) t.textContent = title;
  if (d) d.textContent = desc;
  if (ok) ok.textContent = okText;
  confirmCallback = onConfirm;
  modal.classList.add("show");
}

function closeConfirmModal() {
  const modal = $("confirmModal");
  if (modal) modal.classList.remove("show");
  confirmCallback = null;
}

function maybeRequestNotificationPermission() {
  if (state.notifAsked) return;
  state.notifAsked = true;
  try {
    if (typeof Notification !== "undefined" && Notification.permission === "default" && typeof Notification.requestPermission === "function") {
      Promise.resolve(Notification.requestPermission()).catch(() => {});
    }
  } catch {}
}

function maybeNotifyIncoming(m) {
  try {
    if (typeof Notification === "undefined" || Notification.permission !== "granted") return;
    const isHidden = (typeof document !== "undefined") && (document.hidden || (typeof document.hasFocus === "function" && !document.hasFocus()));
    if (!isHidden) return;
    const sender = m.peerName || "附近设备";
    const body = m.type === "text" ? String(m.text || "").slice(0, 120) : `发来文件：${m.filename || "文件"}`;
    const n = new Notification(`LanDrop · ${sender}`, { body });
    if (n && typeof n.onclick !== "undefined") {
      n.onclick = () => { try { window.focus?.(); n.close?.(); } catch {} };
    }
  } catch {}
}

function loadSavedSharedRoots() {
  if (!api.mockMode) return;
  try {
    const raw = localStorage.getItem("landrop-custom-shared-roots");
    if (!raw) return;
    const extra = JSON.parse(raw);
    if (Array.isArray(extra)) {
      for (const item of extra) {
        if (item?.id && !api.sharedRoots.some(r => r.id === item.id)) {
          api.sharedRoots.push(item);
        }
      }
    }
  } catch {}
}

function saveCustomSharedRoots() {
  if (!api.mockMode) return;
  const custom = api.sharedRoots.filter(r => r.removable);
  try { localStorage.setItem("landrop-custom-shared-roots", JSON.stringify(custom)); } catch {}
}

const $ = (id) => document.getElementById(id);

function toast(msg) {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove("show"), 2600);
}

function fmtSize(bytes) {
  const units = ["B", "KB", "MB", "GB"];
  let v = Number(bytes) || 0;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function osIcon(os) {
  return osIconSvg(os, 18);
}

function hydrateStaticIcons() {
  document.querySelectorAll("[data-ico]").forEach(el => {
    const fn = ICONS[el.dataset.ico];
    if (fn) el.innerHTML = fn(el.dataset.ico === "grid" || el.dataset.ico === "list" ? 14 : 16);
  });
}

function applyModeChrome() {
  const demoBar = $("demoBar");
  if (demoBar) {
    demoBar.style.display = api.mockMode ? "" : "none";
  }
  const ver = $("brandVersion");
  if (ver) {
    ver.textContent = api.mockMode ? "v3.0 UI 原型" : `v${api.me.version || "3.0.2"}`;
  }
  const dlInput = $("setDownloadDir");
  if (dlInput && !api.mockMode) {
    dlInput.readOnly = false;
  }
}

function applyTheme(mode) {
  state.themeMode = mode;
  localStorage.setItem("landrop-theme-mode", mode);
  const preset = WALLPAPER_PRESETS.find(p => p.id === state.bgPreset);
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  let resolved = mode === "auto" ? (prefersDark ? "dark" : "light") : mode;
  if (mode === "auto" && preset && preset.tone && preset.tone !== "auto") {
    resolved = preset.tone;
  }
  document.documentElement.dataset.theme = resolved;
  document.querySelectorAll("[data-theme-set]").forEach(btn => {
    btn.classList.toggle("btn-primary", btn.dataset.themeSet === mode);
    btn.classList.toggle("btn-secondary", btn.dataset.themeSet !== mode);
  });
}

const VIEW_ORDER = ["transfer", "wan", "shared", "diagnostics", "settings"];
const viewScroll = {};
const peerScroll = {};
let viewAnimGen = 0;

function moveNavLens(animate) {
  const bar = document.querySelector(".nav-group");
  if (!bar) return;
  let lens = bar.querySelector(".nav-lens");
  if (!lens) {
    lens = document.createElement("span");
    lens.className = "nav-lens no-anim";
    bar.insertBefore(lens, bar.firstChild);
  }
  const active = bar.querySelector(".nav-item.active");
  if (!active) return;
  if (animate && lens.classList.contains("no-anim")) {
    lens.classList.remove("no-anim");
    void lens.offsetWidth;
  } else if (!animate) {
    lens.classList.add("no-anim");
  }
  lens.style.height = active.offsetHeight + "px";
  lens.style.setProperty("--lens-y", active.offsetTop + "px");
  if (animate) {
    lens.classList.remove("moving");
    void lens.offsetWidth;
    lens.classList.add("moving");
  } else {
    void lens.offsetWidth;
    requestAnimationFrame(() => lens.classList.remove("no-anim"));
  }
}

function switchView(name) {
  const prev = state.view;
  const changed = prev !== name;
  if (changed) {
    const prevEl = $(`view-${prev}`);
    const prevScroller = prevEl?.querySelector(".timeline, .page-scroll");
    if (prevScroller) viewScroll[prev] = prevScroller.scrollTop;
  }
  state.view = name;
  document.querySelectorAll(".nav-item").forEach(el => {
    el.classList.toggle("active", el.dataset.view === name);
  });
  const forward = VIEW_ORDER.indexOf(name) >= VIEW_ORDER.indexOf(prev);
  const gen = ++viewAnimGen;
  document.querySelectorAll(".view").forEach(el => {
    const on = el.id === `view-${name}`;
    el.classList.toggle("active", on);
    el.classList.remove("v-enter-fwd", "v-enter-back", "v-peer-switch");
    if (on && changed) {
      let targets;
      if (name === "transfer") {
        targets = el.querySelectorAll(".timeline > *");
      } else if (el.querySelector(".page-scroll")) {
        targets = el.querySelectorAll(".page-scroll > .panel-card");
      } else {
        targets = el.children;
      }
      Array.from(targets).forEach((c, i) => c.style.setProperty("--stagger", i));
      void el.offsetWidth;
      el.classList.add(forward ? "v-enter-fwd" : "v-enter-back");
      const nextScroller = el.querySelector(".timeline, .page-scroll");
      if (nextScroller && viewScroll[name] != null) {
        nextScroller.scrollTop = viewScroll[name];
      }
      setTimeout(() => {
        if (viewAnimGen === gen) el.classList.remove("v-enter-fwd", "v-enter-back");
      }, 460);
    }
  });
  moveNavLens(changed);
  if (name === "transfer" && state.selectedPeerId) {
    state.unreadByPeer.delete(state.selectedPeerId);
    renderPeers();
  }
  if (name === "diagnostics") refreshDiagnostics();
  if (name === "shared") refreshSharedData();
  if (name === "wan") refreshWan();
  if (name === "settings") renderSettings();
}

function syncUnreadCounts() {
  const msgs = Array.isArray(api.messages) ? api.messages : [];
  if (!state.historySeeded) {
    for (const m of msgs) {
      if (m?.id != null) state.seenHistoryIds.add(m.id);
    }
    state.historySeeded = true;
    return;
  }
  for (const m of msgs) {
    if (!m || m.id == null || state.seenHistoryIds.has(m.id)) continue;
    state.seenHistoryIds.add(m.id);
    if (m.direction === "received" && m.peer_id && (m.peer_id !== state.selectedPeerId || state.view !== "transfer")) {
      state.unreadByPeer.set(m.peer_id, (state.unreadByPeer.get(m.peer_id) || 0) + 1);
    }
    if (m.direction === "received" && typeof maybeNotifyIncoming === "function") {
      maybeNotifyIncoming(m);
    }
  }
}

function selectedPeer() {
  if (!state.selectedPeerId) return null;
  const sidebarPeers = api.getSidebarPeers();
  const found = sidebarPeers.find(p => p.device_id === state.selectedPeerId);
  if (found) return found;
  state.selectedPeerId = null;
  return null;
}

function renderComposerState(peer) {
  const dz = $("dropZone");
  const ta = $("msgInput");
  const btnSend = $("btnSendMsg");
  const btnFile = $("btnPickFile");
  const btnFolder = $("btnPickFolder");
  if (!ta || !btnSend || !btnFile || !btnFolder) return;
  const canSend = Boolean(peer && peer.online !== false);
  ta.disabled = !canSend;
  btnSend.disabled = !canSend;
  btnFile.disabled = !canSend;
  btnFolder.disabled = !canSend;
  if (dz) dz.classList.toggle("is-disabled", !canSend);
  if (!peer) {
    ta.placeholder = "请先在左侧选择一台设备，再发送文字或文件";
  } else if (peer.online === false) {
    ta.placeholder = `「${peer.device_name}」当前离线，仅可浏览历史对话；上线后即可发送`;
  } else {
    ta.placeholder = "输入文字或拖拽文件到此处发送（Enter 发送，Shift+Enter 换行）";
  }
}

function renderPeers() {
  const list = $("deviceList");
  const peers = api.getSidebarPeers();
  if (!peers.length) {
    list.innerHTML = `<div style="padding:14px 10px;font-size:12px;color:var(--text-tertiary);text-align:center;line-height:1.5">
      ${api.backendOffline ? "后端未连接，等待恢复…" : "正在扫描同一局域网设备…"}
    </div>`;
    return;
  }

  selectedPeer();
  const pinnedList = peers.filter(p => p.pinned);
  const nearbyList = peers.filter(p => !p.pinned);
  const trustedSet = new Set(api.trusted.map(t => t.device_id));

  const renderRow = (p) => {
    const isOnline = p.online !== false;
    const selected = p.device_id === state.selectedPeerId ? "selected" : "";
    const offlineCls = isOnline ? "" : "is-offline";
    const dotCls = !isOnline ? "offline" : (p.mode === "wan" ? "wan" : "");
    const tag = p.fingerprintChanged
      ? `<span class="trust-tag pill-danger">指纹已变</span>`
      : p.trusted
        ? `<span class="trust-tag pill-ok">${p.pinned && !isOnline ? "常驻" : "已信任"}</span>`
        : `<span class="trust-tag pill-warn">待核对</span>`;
    const subAddr = isOnline ? (p.ip || "") : "离线";
    const unread = state.unreadByPeer.get(p.device_id) || 0;
    const unreadHtml = unread > 0 ? `<span class="unread-badge">${unread > 99 ? "99+" : unread}</span>` : "";
    const pinHtml = trustedSet.has(p.device_id)
      ? `<button type="button" class="pin-btn ${p.pinned ? "pinned" : ""}" data-pin-peer="${esc(p.device_id)}" data-next-pinned="${p.pinned ? "0" : "1"}" title="${p.pinned ? "取消固定到侧边栏" : "固定到侧边栏"}">${ICONS.pin(13)}</button>`
      : "";
    return `
      <div class="device-card ${selected} ${offlineCls}">
        <button type="button" class="device-card-main" data-peer-id="${esc(p.device_id)}">
          <div class="device-avatar">
            ${osIcon(p.os)}
            <span class="status-dot ${dotCls}"></span>
          </div>
          <div class="device-meta">
            <div class="device-name">${esc(p.device_name)}</div>
            <div class="device-sub">
              <span>${esc(subAddr)}</span>
              ${tag}
            </div>
          </div>
          ${unreadHtml}
        </button>
        ${pinHtml}
      </div>
    `;
  };

  let html = "";
  if (pinnedList.length) {
    html += `<div class="device-group-label"><span>已固定</span><span>${pinnedList.length}</span></div>`;
    html += pinnedList.map(renderRow).join("");
  }
  if (nearbyList.length) {
    html += `<div class="device-group-label"><span>附近发现</span><span>${nearbyList.length}</span></div>`;
    html += nearbyList.map(renderRow).join("");
  }
  list.innerHTML = html;

  list.querySelectorAll(".device-card-main").forEach(btn => {
    btn.addEventListener("click", () => {
      const prevPeerId = state.selectedPeerId;
      const newPeerId = btn.dataset.peerId;
      const wasTransfer = state.view === "transfer";
      const scroller = $("timeline");
      if (prevPeerId && scroller && wasTransfer) {
        peerScroll[prevPeerId] = scroller.scrollTop;
      }
      state.selectedPeerId = newPeerId;
      state.unreadByPeer.delete(newPeerId);
      switchView("transfer");
      renderPeers();
      renderHeader();
      renderTimeline();
      if (scroller && prevPeerId !== newPeerId) {
        const savedScroll = peerScroll[newPeerId];
        scroller.scrollTop = savedScroll != null ? savedScroll : scroller.scrollHeight;
      }
      if (wasTransfer && prevPeerId !== state.selectedPeerId) {
        const tv = $("view-transfer");
        if (tv) {
          const gen = ++viewAnimGen;
          tv.querySelectorAll(".timeline > *").forEach((c, i) => c.style.setProperty("--stagger", i));
          tv.classList.remove("v-enter-fwd", "v-enter-back", "v-peer-switch");
          void tv.offsetWidth;
          tv.classList.add("v-peer-switch");
          setTimeout(() => {
            if (viewAnimGen === gen) tv.classList.remove("v-peer-switch");
          }, 300);
        }
      }
      if (state.finder.source === "peer") {
        state.finder.path = [];
        refreshSharedData();
      }
    });
  });

  list.querySelectorAll("[data-pin-peer]").forEach(btn => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const id = btn.dataset.pinPeer;
      const nextPinned = btn.dataset.nextPinned === "1";
      btn.disabled = true;
      try {
        await api.setPeerPinned(id, nextPinned);
        renderPeers();
        renderHeader();
        renderTimeline();
        renderSettings();
        toast(nextPinned ? "已固定到侧边栏" : "已取消固定（可在「设置 → 已信任设备」重新固定）");
      } catch (err) {
        btn.disabled = false;
        toast(`操作失败：${err.message}`);
      }
    });
  });
}

function renderHeader() {
  const peer = selectedPeer();
  renderComposerState(peer);
  const btnClear = $("btnClearChat");
  if (btnClear) {
    btnClear.disabled = !peer || !api.messages.some(m => m.peer_id === peer.device_id);
  }
  if (!peer) {
    $("headerAvatar").innerHTML = ICONS.wan(18);
    $("headerTitle").textContent = api.backendOffline ? "后端服务未连接" : "未选择设备";
    $("headerSub").textContent = api.backendOffline
      ? "请点击顶部「重试连接」或进入诊断中心排查"
      : "请在左侧选择一台设备查看对应对话并开始传输";
    $("btnVerifyPeer").textContent = "核对指纹";
    $("btnVerifyPeer").disabled = true;
    return;
  }
  $("btnVerifyPeer").disabled = false;
  $("headerAvatar").innerHTML = osIcon(peer.os);
  $("headerTitle").textContent = peer.device_name;
  if (peer.online === false) {
    $("headerSub").textContent = peer.pinned
      ? "离线 · 已信任（常驻侧边栏）"
      : "离线 · 已信任";
    $("btnVerifyPeer").textContent = "查看指纹";
    return;
  }
  const linkMode = peer.wan_transport === "tunnel"
    ? "跨网 · HTTPS 隧道"
    : peer.mode === "wan"
      ? (peer.wan_transport === "relay" ? "跨公网 · 密文中继" : "跨公网 · P2P 直连")
      : "局域网直连 · TLS 1.3";
  const trustText = peer.fingerprintChanged
    ? "指纹已变更（需先撤销旧信任）"
    : peer.trusted
      ? "已信任"
      : "未配对（需核对指纹）";
  const addr = peer.port && peer.mode !== "wan" ? `${peer.ip}:${peer.port}` : (peer.ip || "");
  $("headerSub").textContent = `${addr} · ${linkMode} · ${trustText}`;
  $("btnVerifyPeer").textContent = peer.fingerprintChanged
    ? "重新配对"
    : peer.trusted
      ? "核对指纹"
      : "立即配对";
}

function renderTimeline() {
  const peer = selectedPeer();
  const box = $("timeline");
  const allItems = [...api.messages, ...api.activeTransfers];
  const items = peer ? allItems.filter(m => m.peer_id && m.peer_id === peer.device_id) : [];
  const activeCount = allItems.filter(m => m.status === "uploading" || m.status === "paused").length;
  $("navActiveCount").textContent = String(activeCount);

  if (!peer) {
    box.innerHTML = `
      <div class="empty-state-card">
        <div style="margin-bottom:10px;color:var(--accent)">${ICONS.transfer(28)}</div>
        <div style="font-weight:700;color:var(--text-primary);margin-bottom:5px;font-size:15px">选择左侧设备查看对话</div>
        <div style="font-size:12.5px;line-height:1.5">不同设备之间的聊天与文件传输相互独立，选择指定设备后显示对应记录。</div>
      </div>`;
    return;
  }

  if (!items.length) {
    const title = peer.online === false ? `${esc(peer.device_name)}（当前离线）` : `开始向 ${esc(peer.device_name)} 发送`;
    const sub = peer.online === false
      ? "该设备当前离线，暂无历史对话；上线后即可加密直传。"
      : "拖拽文件或输入文字即可加密直传，大文件自动开启 4 MB 分块断点续传。";
    box.innerHTML = `
      <div class="empty-state-card">
        <div style="margin-bottom:10px;color:var(--accent)">${ICONS.transfer(28)}</div>
        <div style="font-weight:700;color:var(--text-primary);margin-bottom:5px;font-size:15px">${title}</div>
        <div style="font-size:12.5px;line-height:1.5">${sub}</div>
      </div>`;
    return;
  }

  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 140;

  box.innerHTML = items.map(m => {
    const isMe = m.direction === "sent";
    const rowCls = isMe ? "me" : "peer";
    const metaLabel = (!api.mockMode && m.peerName) ? `${esc(m.peerName)} · ${esc(m.time)}` : esc(m.time);

    if (m.type === "text") {
      return `
        <div class="msg-row ${rowCls}">
          <div class="bubble" data-copy-text="${esc(m.text)}" title="点击复制文字">${esc(m.text)}</div>
          <div class="msg-meta">${metaLabel}</div>
        </div>
      `;
    }
    const pct = m.size ? Math.min(100, Math.round((m.receivedBytes / m.size) * 100)) : 100;
    const fillCls = m.status === "done" ? "done" : m.status === "paused" ? "paused" : m.status === "error" ? "error" : "";
    const statusLine = m.status === "done"
      ? `${fmtSize(m.size)}${m.skipped ? " · 对方已有同名文件" : ""}${m.speedMbps ? ` · ${m.speedMbps} MB/s` : ""}`
      : m.status === "paused"
      ? `${fmtSize(m.receivedBytes)} / ${fmtSize(m.size)} · 已暂停（可从断点秒续）`
      : m.status === "error"
      ? `传输失败：${esc(m.error || "网络中断")}`
      : `${fmtSize(m.receivedBytes)} / ${fmtSize(m.size)}${m.speedMbps ? ` · ${m.speedMbps} MB/s` : ""}${m.etaSec ? ` · 剩余 ${m.etaSec}s` : ""}`;

    const footerHint = m.status === "done"
      ? (m.skipped ? "已跳过同名文件" : "已自动完成校验")
      : m.status === "paused"
      ? "断点已保存"
      : m.status === "error"
      ? "传输未完成"
      : "自动校验完整性";

    if (m.status === "error" && isIntegrityError(m.error) && !state.alertedIntegrityIds.has(m.id)) {
      state.alertedIntegrityIds.add(m.id);
      showIntegrityAlert(m.filename, m.error);
    }

    const actionBtns = m.status === "uploading"
      ? `${!m.legacy ? `<button class="btn btn-secondary btn-sm" data-act="pause" data-id="${esc(m.id)}">暂停</button>` : ""}
         <button class="btn btn-danger btn-sm" data-act="cancel" data-id="${esc(m.id)}">取消</button>`
      : m.status === "paused"
      ? `<button class="btn btn-primary btn-sm" data-act="resume" data-id="${esc(m.id)}">继续续传</button>
         <button class="btn btn-danger btn-sm" data-act="cancel" data-id="${esc(m.id)}">取消</button>`
      : m.status === "done"
      ? (!isMe || api.mockMode ? `<button class="btn btn-ghost btn-sm" data-act="reveal" data-id="${esc(m.id)}">定位文件</button>` : "")
      : `<button class="btn btn-primary btn-sm" data-act="resume" data-id="${esc(m.id)}">断点重试</button>
         <button class="btn btn-danger btn-sm" data-act="cancel" data-id="${esc(m.id)}">移除</button>`;

    const thumbHtml = m.status === "done" && m.previewUrl && isImageName(m.filename)
      ? `<img class="chat-img-thumb" src="${esc(m.previewUrl)}" alt="${esc(m.filename)}" loading="lazy" data-lightbox-src="${esc(m.previewUrl)}" data-lightbox-name="${esc(m.filename)}" data-lightbox-rel="${!isMe && !api.mockMode ? esc(m.rel_path || m.filename) : ""}" onerror="this.style.display='none'">`
      : "";

    return `
      <div class="msg-row ${rowCls}">
        <div class="file-card">
          <div class="file-card-top">
            <div class="file-icon">${ICONS.file(20)}</div>
            <div class="file-info">
              <div class="file-name">${esc(m.filename)}</div>
              <div class="file-sub">${statusLine}</div>
            </div>
            <span class="pill-badge ${m.status === "done" ? "pill-ok" : m.status === "paused" ? "pill-warn" : m.status === "error" ? "pill-danger" : "pill-neutral"}">${pct}%</span>
          </div>
          ${thumbHtml}
          <div class="progress-track">
            <div class="progress-fill ${fillCls}" style="width:${pct}%"></div>
          </div>
          <div class="file-card-actions">
            <span>${footerHint}</span>
            ${actionBtns.trim() ? `<div style="display:flex;gap:6px">${actionBtns}</div>` : ""}
          </div>
        </div>
        <div class="msg-meta">${metaLabel}</div>
      </div>
    `;
  }).join("");

  box.querySelectorAll(".bubble[data-copy-text]").forEach(bubble => {
    bubble.addEventListener("click", async () => {
      try {
        const sel = window.getSelection?.()?.toString();
        if (sel) return;
      } catch {}
      const txt = bubble.dataset.copyText || "";
      try {
        await navigator.clipboard.writeText(txt);
        toast("已复制文字");
      } catch {
        toast("复制失败，请长按或划选复制");
      }
    });
  });

  box.querySelectorAll(".chat-img-thumb[data-lightbox-src]").forEach(img => {
    img.addEventListener("click", () => {
      openLightbox(img.dataset.lightboxSrc, img.dataset.lightboxName, img.dataset.lightboxRel);
    });
  });

  box.querySelectorAll("[data-act]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id;
      const act = btn.dataset.act;

      if (!api.mockMode) {
        const live = api.activeTransfers.find(x => x.id === id);
        const hist = api.messages.find(x => x.id === id);
        if (act === "pause" && live) {
          api.pauseTransfer(id);
          toast("已暂停，稍后可从断点继续");
          renderTimeline();
        } else if (act === "resume" && live) {
          const target = selectedPeer();
          if (!target || target.device_id !== live.peer_id) {
            return toast("请先选中原目标设备再续传");
          }
          if (target.online === false) {
            return toast(`「${target.device_name}」当前离线，上线后即可继续续传`);
          }
          toast("正在从断点继续传输（跳过已完成分块）…");
          api.resumeTransfer(id, target, state.conflict, () => renderTimeline()).catch(err => {
            toast(`续传失败：${err.message}`);
            renderTimeline();
          });
        } else if (act === "cancel" && live) {
          await api.cancelTransfer(id);
          toast("已取消并清理远端临时文件");
          renderTimeline();
        } else if (act === "reveal" && hist) {
          try {
            await api.openFolder("downloads", hist.rel_path || hist.filename);
            toast("已在系统文件管理器中定位该文件");
          } catch (err) {
            toast(err.message || "无法定位该文件");
          }
        }
        return;
      }

      // Mock mode behavior
      const item = api.messages.find(x => x.id === id);
      if (!item) return;
      if (act === "pause") {
        item.status = "paused";
        api.addLog(`transfer: paused ${item.filename} at ${Math.round(item.receivedBytes / item.size * 100)}%`);
        toast("已暂停，稍后可从断点继续");
      } else if (act === "resume") {
        if (api.scenario === "disk_full") {
          item.status = "error";
          item.error = "接收端磁盘空间不足 (HTTP 507)";
          toast("接收端磁盘空间不足，请前往诊断中心");
        } else {
          item.status = "uploading";
          toast("已从断点继续传输（跳过已完成分块）");
        }
      } else if (act === "cancel") {
        api.messages = api.messages.filter(x => x.id !== item.id);
        api.addLog(`transfer: canceled ${item.filename} and cleaned remote partial`);
        toast("已取消并清理远端临时文件");
      } else if (act === "reveal") {
        toast("已在系统文件管理器中定位该文件");
      }
      renderTimeline();
    });
  });

  if (nearBottom) box.scrollTop = box.scrollHeight;
}

function detectGpuAccelerated() {
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) return { ok: false, reason: "WebGL 不可用" };
    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
    const renderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "") : "";
    if (/swiftshader|llvmpipe|software|basic render/i.test(renderer)) {
      return { ok: false, reason: `检测到软件渲染器 (${renderer})` };
    }
    return { ok: true, reason: renderer || "硬件加速可用" };
  } catch {
    return { ok: false, reason: "无法初始化图形上下文" };
  }
}

const gpuProbe = detectGpuAccelerated();

function applyRenderMode(mode) {
  state.renderMode = mode;
  localStorage.setItem("landrop-render-mode", mode);
  const resolved = mode === "auto" ? (gpuProbe.ok ? "gpu" : "cpu") : mode;
  document.documentElement.dataset.render = resolved;
  api.renderInfo = { mode, resolved, detail: gpuProbe.reason };

  document.querySelectorAll("[data-render-set]").forEach(btn => {
    btn.classList.toggle("btn-primary", btn.dataset.renderSet === mode);
    btn.classList.toggle("btn-secondary", btn.dataset.renderSet !== mode);
  });
  const hint = $("renderModeHint");
  if (hint) {
    hint.textContent = resolved === "cpu"
      ? `当前运行：纯 CPU 软解模式（已关闭 GPU 实时模糊，零驱动依赖，${gpuProbe.reason}）`
      : `当前运行：液态玻璃硬件渲染（${gpuProbe.reason}）`;
  }
  applyBackground();
}

// One-shot offscreen 2D Canvas blur for CPU software mode (computes ONCE on wallpaper change -> 0% idle CPU)
function bakeCpuBlurredImage(srcDataUrl, blurPx, cb) {
  const img = new Image();
  img.onload = () => {
    const scale = 0.25;
    const w = Math.max(64, Math.round(img.width * scale));
    const h = Math.max(64, Math.round(img.height * scale));
    const c = document.createElement("canvas");
    c.width = w;
    c.height = h;
    const ctx = c.getContext("2d");
    if (!ctx) return cb(srcDataUrl);
    ctx.filter = `blur(${Math.max(2, Math.round(blurPx * 0.45))}px)`;
    ctx.drawImage(img, 0, 0, w, h);
    try { cb(c.toDataURL("image/jpeg", 0.82)); } catch { cb(srcDataUrl); }
  };
  img.onerror = () => cb(srcDataUrl);
  img.src = srcDataUrl;
}

function applyBackground() {
  const layer = $("bgLayer");
  const root = document.documentElement;
  root.style.setProperty("--glass-alpha", (state.glassAlpha / 100).toFixed(2));
  root.style.setProperty("--glass-blur", `${state.glassBlur}px`);
  root.style.setProperty("--bg-scrim-alpha", (state.bgScrim / 100).toFixed(2));
  $("rangeAlpha").value = String(state.glassAlpha);
  $("alphaVal").textContent = `${state.glassAlpha}%`;
  $("rangeBlur").value = String(state.glassBlur);
  $("blurVal").textContent = `${state.glassBlur}px`;
  $("rangeScrim").value = String(state.bgScrim);
  $("scrimVal").textContent = `${state.bgScrim}%`;

  const preset = WALLPAPER_PRESETS.find(p => p.id === state.bgPreset) || WALLPAPER_PRESETS[0];
  applyTheme(state.themeMode);
  const isDark = root.dataset.theme === "dark";
  const cpuTone = (isDark ? preset.cpuDark : preset.cpuLight)
    || (isDark
      ? { sidebar: "rgba(15, 32, 50, 0.70)", surface: "rgba(16, 36, 56, 0.60)" }
      : { sidebar: "rgba(244, 248, 255, 0.74)", surface: "rgba(248, 251, 255, 0.66)" });
  root.style.setProperty("--cpu-sidebar", cpuTone.sidebar);
  root.style.setProperty("--cpu-surface", cpuTone.surface);

  const bTone = (isDark ? preset.bubbleDark : preset.bubbleLight)
    || (isDark ? WALLPAPER_PRESETS[0].bubbleDark : WALLPAPER_PRESETS[0].bubbleLight);
  root.style.setProperty("--bubble-me", bTone.me);
  root.style.setProperty("--bubble-me-border", bTone.meBorder);
  root.style.setProperty("--bubble-me-text", bTone.meText);
  root.style.setProperty("--bubble-me-sub", bTone.meSub);
  root.style.setProperty("--bubble-peer", bTone.peer);
  root.style.setProperty("--bubble-peer-border", bTone.peerBorder);
  root.style.setProperty("--bubble-peer-text", bTone.peerText);
  root.style.setProperty("--bubble-peer-sub", bTone.peerSub);

  const isCpu = root.dataset.render === "cpu";
  if (state.bgPreset === "custom" && state.bgCustomData) {
    if (isCpu) {
      bakeCpuBlurredImage(state.bgCustomData, state.glassBlur, (baked) => {
        layer.style.backgroundImage = `url(${baked})`;
      });
    } else {
      layer.style.backgroundImage = `url(${state.bgCustomData})`;
    }
  } else {
    layer.style.backgroundImage = preset && preset.css ? preset.css : "";
  }
  renderWallpaperSwatches();
}

function renderWallpaperSwatches() {
  const grid = $("wallpaperGrid");
  if (!grid) return;
  const swatches = WALLPAPER_PRESETS.map(p => {
    const bg = p.css || "linear-gradient(135deg, #dbeafe 0%, #ede9fe 50%, #cffafe 100%)";
    const active = state.bgPreset === p.id ? "active" : "";
    return `<button class="wp-swatch ${active}" data-wp="${p.id}" style="background:${bg}"><span class="wp-label">${p.name}</span></button>`;
  });
  if (state.bgCustomData) {
    const active = state.bgPreset === "custom" ? "active" : "";
    swatches.push(`<button class="wp-swatch ${active}" data-wp="custom" style="background:url(${state.bgCustomData}) center/cover"><span class="wp-label">自定义图片</span></button>`);
  }
  grid.innerHTML = swatches.join("");
  grid.querySelectorAll("[data-wp]").forEach(btn => {
    btn.addEventListener("click", () => {
      state.bgPreset = btn.dataset.wp;
      localStorage.setItem("landrop-bg-preset", state.bgPreset);
      applyBackground();
      toast("背景已更新");
    });
  });
}

function itemIcon(item, size = 28) {
  return fileIconSvg(item.kind, size);
}

function kindLabel(item) {
  const map = { folder: "文件夹", image: "图片", video: "视频", archive: "压缩/数据", design: "设计稿", doc: "文档" };
  return map[item.kind] || "文件";
}

function currentFinderItems() {
  let list = [];
  if (!api.mockMode && state.finder.source === "local") {
    list = state.finder.liveItems || [];
  } else {
    let rootTree = api.peerSharedTree;
    if (state.finder.source === "local") {
      const root = api.sharedRoots.find(r => r.id === state.finder.rootId) || api.sharedRoots[0];
      rootTree = root ? (root.tree || []) : [];
    }
    list = rootTree;
    for (const seg of state.finder.path) {
      const next = list.find(i => i.kind === "folder" && i.name === seg);
      if (!next) { list = []; break; }
      list = next.children || [];
    }
  }
  const q = state.finder.query.trim().toLowerCase();
  if (q) list = list.filter(i => i.name.toLowerCase().includes(q));
  return list;
}

async function refreshSharedData() {
  if (api.mockMode) {
    renderShared();
    return;
  }
  state.finder.loading = true;
  state.finder.error = "";
  renderShared();

  try {
    if (state.finder.source === "local") {
      if (!api.sharedRoots.length) await api.getSharedRoots();
      if (!api.sharedRoots.some(r => r.id === state.finder.rootId)) {
        state.finder.rootId = api.sharedRoots[0]?.id || "default";
      }
      const res = await api.getLocalSharedTree(state.finder.rootId, state.finder.path.join("/"));
      state.finder.liveItems = res.items || [];
      state.finder.liveRootPath = res.root_path || "";
    } else {
      const peer = selectedPeer();
      if (!peer) {
        api.peerSharedTree = [];
        state.finder.error = "请先在左侧选择一台在线设备";
      } else if (peer.online === false) {
        api.peerSharedTree = [];
        state.finder.error = `「${peer.device_name}」当前离线，上线后可浏览对方共享箱`;
      } else if (!peer.trusted) {
        api.peerSharedTree = [];
        state.finder.error = `请先核对并信任「${peer.device_name}」的设备指纹后再浏览对方共享箱`;
      } else {
        await api.getPeerShared(peer);
      }
    }
  } catch (err) {
    state.finder.error = err?.message || "读取共享箱失败";
    if (state.finder.source === "local") state.finder.liveItems = [];
    else api.peerSharedTree = [];
  } finally {
    state.finder.loading = false;
    renderShared();
  }
}

function renderShared() {
  const peer = selectedPeer();
  const isLocal = state.finder.source === "local";

  document.querySelectorAll("#finderSourceSeg button").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.source === state.finder.source);
  });
  document.querySelectorAll("#finderViewSeg button").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.layout === state.finder.layout);
  });

  // Left Finder sidebar
  const rootsBox = $("finderRootsList");
  if (isLocal) {
    const roots = api.sharedRoots;
    if (roots.length && !roots.some(r => r.id === state.finder.rootId)) {
      state.finder.rootId = roots[0].id;
    }
    rootsBox.innerHTML = roots.length
      ? roots.map(r => `
        <div style="display:flex;align-items:center;gap:2px">
          <button class="finder-root-item ${r.id === state.finder.rootId ? "active" : ""}" data-root-id="${esc(r.id)}">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:inline-flex;align-items:center;gap:6px">${ICONS.shared(14)} ${esc(r.name)}</span>
          </button>
          ${r.removable ? `<button class="icon-btn" data-del-root="${esc(r.id)}" title="移除该共享路径" style="width:24px;height:24px;font-size:11px">✕</button>` : ""}
        </div>
      `).join("")
      : `<div style="padding:8px 6px;font-size:11.5px;color:var(--text-tertiary)">暂无共享目录</div>`;

    rootsBox.querySelectorAll("[data-root-id]").forEach(btn => {
      btn.addEventListener("click", () => {
        state.finder.rootId = btn.dataset.rootId;
        state.finder.path = [];
        refreshSharedData();
      });
    });
    rootsBox.querySelectorAll("[data-del-root]").forEach(btn => {
      btn.addEventListener("click", async () => {
        const delId = btn.dataset.delRoot;
        try {
          await api.removeSharedRoot(delId);
          if (state.finder.rootId === delId) {
            state.finder.rootId = api.sharedRoots[0]?.id || "default";
          }
          state.finder.path = [];
          saveCustomSharedRoots();
          await refreshSharedData();
          toast("已移除自定义共享目录");
        } catch (err) {
          toast(`移除失败：${err.message}`);
        }
      });
    });
  } else {
    rootsBox.innerHTML = `
      <button class="finder-root-item active">
        <span style="display:inline-flex;align-items:center;gap:6px">${osIcon(peer?.os)} ${esc(peer?.device_name || "对方设备")}</span>
      </button>
      <div style="padding:8px 6px;font-size:11.5px;color:var(--text-tertiary);line-height:1.45">
        正在以只读访达模式浏览对方共享箱，点击文件可加密拉取到本地。
      </div>
    `;
  }

  // Breadcrumbs
  const activeRoot = api.sharedRoots.find(r => r.id === state.finder.rootId) || api.sharedRoots[0];
  const rootLabel = isLocal ? (activeRoot?.name || "本机共享箱") : `${peer?.device_name || "对方"} 共享箱`;
  const crumbs = [`<button class="crumb-btn ${state.finder.path.length === 0 ? "current" : ""}" data-crumb="-1">${esc(rootLabel)}</button>`];
  state.finder.path.forEach((seg, idx) => {
    const isLast = idx === state.finder.path.length - 1;
    crumbs.push(`<span style="color:var(--text-tertiary)">›</span>`);
    crumbs.push(`<button class="crumb-btn ${isLast ? "current" : ""}" data-crumb="${idx}">${esc(seg)}</button>`);
  });
  $("finderBreadcrumbs").innerHTML = crumbs.join("");
  $("finderBreadcrumbs").querySelectorAll("[data-crumb]").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.crumb);
      state.finder.path = idx < 0 ? [] : state.finder.path.slice(0, idx + 1);
      if (isLocal && !api.mockMode) refreshSharedData();
      else renderShared();
    });
  });

  const basePath = isLocal ? (state.finder.liveRootPath || activeRoot?.path || api.me.shared_dir || "") : "";
  $("finderCurrentRealPath").textContent = isLocal
    ? `${basePath}${state.finder.path.length ? "/" + state.finder.path.join("/") : ""}`
    : `tls://${peer?.ip || ""}/shared${state.finder.path.length ? "/" + state.finder.path.join("/") : ""}`;

  // Content area (Grid or List)
  const content = $("finderContent");
  if (state.finder.loading) {
    $("finderStatusLeft").textContent = "加载中…";
    content.innerHTML = `<div style="padding:48px 12px;text-align:center;color:var(--text-tertiary)">正在读取共享目录…</div>`;
    return;
  }
  if (state.finder.error) {
    $("finderStatusLeft").textContent = "0 个项目";
    content.innerHTML = `<div style="padding:48px 12px;text-align:center;color:var(--text-tertiary)">${esc(state.finder.error)}</div>`;
    return;
  }

  const items = currentFinderItems();
  $("finderStatusLeft").textContent = `${items.length} 个项目`;

  if (!items.length) {
    content.innerHTML = `<div style="padding:48px 12px;text-align:center;color:var(--text-tertiary)">此文件夹为空或无匹配文件</div>`;
    return;
  }

  if (state.finder.layout === "grid") {
    content.innerHTML = `<div class="finder-grid">${items.map((item, idx) => `
      <button class="finder-tile" data-fidx="${idx}">
        <div class="finder-tile-icon">${itemIcon(item)}</div>
        <div class="finder-tile-name">${esc(item.name)}</div>
        <div class="finder-tile-meta">${item.kind === "folder" ? (Array.isArray(item.children) ? `${item.children.length} 项` : "文件夹") : fmtSize(item.size)}</div>
      </button>
    `).join("")}</div>`;
  } else {
    content.innerHTML = `
      <table class="finder-table">
        <thead>
          <tr><th>名称</th><th style="width:110px">大小</th><th style="width:110px">类型</th><th style="width:120px">修改时间</th><th style="width:90px">操作</th></tr>
        </thead>
        <tbody>
          ${items.map((item, idx) => `
            <tr data-fidx="${idx}" style="cursor:pointer">
              <td><span style="margin-right:8px;vertical-align:middle">${itemIcon(item, 16)}</span><strong>${esc(item.name)}</strong></td>
              <td>${item.kind === "folder" ? "--" : fmtSize(item.size)}</td>
              <td>${kindLabel(item)}</td>
              <td>${esc(item.modified || "--")}</td>
              <td>${item.kind === "folder" ? `<span style="color:var(--accent)">打开 ›</span>` : `<span style="color:var(--accent)">${isLocal ? "定位" : "拉取"}</span>`}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  content.querySelectorAll("[data-fidx]").forEach(el => {
    const item = items[Number(el.dataset.fidx)];
    el.addEventListener("click", async () => {
      if (item.kind === "folder") {
        state.finder.path.push(item.name);
        if (isLocal && !api.mockMode) refreshSharedData();
        else renderShared();
      } else if (isLocal) {
        if (api.mockMode) {
          toast(`已在访达中定位：${item.name}`);
        } else {
          try {
            const rel = item.rel_path || [...state.finder.path, item.name].join("/");
            await api.openFolder("shared", rel, state.finder.rootId);
            toast(`已在系统文件管理器中定位：${item.name}`);
          } catch (err) {
            toast(err.message || "无法定位该文件");
          }
        }
      } else {
        if (api.mockMode) {
          toast(`开始加密拉取：${item.name}（自动校验 SHA-256）`);
        } else if (peer) {
          const rel = item.rel_path || [...state.finder.path, item.name].join("/");
          toast(`正在加密拉取：${item.name}…`);
          try {
            await api.pullPeerShared(peer, rel);
            toast(`已拉取并校验 SHA-256：${item.name}`);
            renderTimeline();
          } catch (err) {
            if (isIntegrityError(err.message)) {
              showIntegrityAlert(item.name, err.message);
            } else {
              toast(`拉取失败：${err.message}`);
            }
          }
        }
      }
    });
  });
}

function renderWan() {
  const t = api.tunnelStatus || {};
  const badge = $("tunnelStatusBadge");
  const toggleBtn = $("btnToggleTunnel");
  const copyBtn = $("btnCopyTunnelLink");
  const hint = $("tunnelStatusHint");
  const shareArea = $("tunnelShareArea");
  const qrBox = $("tunnelQrBox");
  const shareUrlBox = $("tunnelShareUrl");

  const tState = t.tunnel_state || "stopped";
  const mState = t.managed_tunnel_state || tState;
  const activeUrl = t.tunnel_url || "";
  const shareUrl = t.share_url || "";
  const qrUri = t.qr_uri || shareUrl;

  if (badge) {
    if (tState === "running" && activeUrl) {
      badge.className = "pill-badge pill-ok";
      badge.textContent = t.custom_url && !t.managed_tunnel_url ? "自定义入口已就绪" : "隧道已开启";
    } else if (mState === "downloading") {
      badge.className = "pill-badge pill-wan";
      badge.textContent = "正在下载 cloudflared…";
    } else if (mState === "starting") {
      badge.className = "pill-badge pill-wan";
      badge.textContent = "正在建立隧道…";
    } else if (tState === "error") {
      badge.className = "pill-badge pill-danger";
      badge.textContent = "启动失败";
    } else {
      badge.className = "pill-badge pill-neutral";
      badge.textContent = "未开启";
    }
  }
  if (toggleBtn) {
    const busy = mState === "downloading" || mState === "starting";
    toggleBtn.disabled = busy;
    if (mState === "running") {
      toggleBtn.textContent = "关闭临时隧道";
      toggleBtn.className = "btn btn-danger btn-sm";
    } else if (mState === "downloading") {
      toggleBtn.textContent = "下载中…";
      toggleBtn.className = "btn btn-secondary btn-sm";
    } else if (mState === "starting") {
      toggleBtn.textContent = "启动中…";
      toggleBtn.className = "btn btn-secondary btn-sm";
    } else {
      toggleBtn.textContent = t.custom_url ? "同时开启临时隧道" : "开启跨网入口";
      toggleBtn.className = "btn btn-primary btn-sm";
    }
  }
  if (copyBtn) copyBtn.style.display = shareUrl ? "" : "none";
  if (hint) {
    if (t.tunnel_error) {
      hint.style.color = "var(--danger)";
      hint.textContent = t.tunnel_error;
    } else if (mState === "downloading") {
      hint.style.color = "var(--text-secondary)";
      hint.textContent = "首次开启正在从 GitHub 官方源按需下载 cloudflared，请稍候…";
    } else if (mState === "starting") {
      hint.style.color = "var(--text-secondary)";
      hint.textContent = "正在以 HTTP/2 (TCP 443) 建立安全隧道，兼容 Clash TUN 与系统代理…";
    } else if (activeUrl) {
      hint.style.color = "var(--text-secondary)";
      hint.textContent = "HTTPS 隧道已就绪（仅暴露加密对等接口，管理界面严格隔离）";
    } else {
      hint.style.color = "var(--text-secondary)";
      hint.textContent = t.cloudflared_installed
        ? "已检测到 cloudflared，点击「开启跨网入口」即可秒开并生成扫码二维码"
        : "首次开启会自动按需下载 cloudflared（或下方填入任意自定义 HTTPS 入口）";
    }
  }
  if (shareArea && qrBox && shareUrlBox) {
    if (shareUrl) {
      shareArea.style.display = "flex";
      shareUrlBox.textContent = shareUrl;
      if (qrBox.dataset.qrUri !== qrUri) {
        try {
          qrBox.innerHTML = renderQrSvg(qrUri, 200);
          qrBox.dataset.qrUri = qrUri;
        } catch {
          qrBox.textContent = "二维码生成失败，请复制右侧链接";
          qrBox.dataset.qrUri = "";
        }
      }
    } else {
      shareArea.style.display = "none";
      qrBox.innerHTML = "";
      qrBox.dataset.qrUri = "";
      shareUrlBox.textContent = "";
    }
  }
  if ($("tunnelCustomUrl") && document.activeElement !== $("tunnelCustomUrl")) {
    $("tunnelCustomUrl").value = t.custom_url || "";
  }

  // Scheme B: Virtual LAN
  const vlanIps = Array.isArray(t.virtual_lan_ips) ? t.virtual_lan_ips : [];
  const vlanBadge = $("vlanStatusBadge");
  if (vlanBadge) {
    if (vlanIps.length) {
      vlanBadge.className = "pill-badge pill-ok";
      vlanBadge.textContent = `已检测到 ${vlanIps.length} 个虚拟内网 IP`;
    } else {
      vlanBadge.className = "pill-badge pill-neutral";
      vlanBadge.textContent = "未检测到虚拟内网";
    }
  }
  const vlanLocalBox = $("vlanLocalIps");
  if (vlanLocalBox) {
    const port = api.me.port || 8765;
    if (!vlanIps.length) {
      vlanLocalBox.innerHTML = `<span class="diag-detail">如已安装 Tailscale / EasyTier，本机 <code>100.64.x.x</code> 地址会自动显示在这里。</span>`;
    } else {
      vlanLocalBox.innerHTML = vlanIps.map(ip => {
        const addr = `${ip}:${port}`;
        return `<button type="button" class="btn btn-secondary btn-sm" data-copy-vlan="${esc(addr)}">复制本机 ${esc(addr)}</button>`;
      }).join("");
      vlanLocalBox.querySelectorAll("[data-copy-vlan]").forEach(btn => {
        btn.addEventListener("click", async () => {
          try {
            if (navigator.clipboard) await navigator.clipboard.writeText(btn.dataset.copyVlan);
            toast(`已复制 ${btn.dataset.copyVlan}`);
          } catch {
            toast(`本机虚拟内网地址：${btn.dataset.copyVlan}`);
          }
        });
      });
    }
  }
  const manualList = Array.isArray(t.manual_peers) ? t.manual_peers : [];
  const vlanListBox = $("vlanManualList");
  if (vlanListBox) {
    if (!manualList.length) {
      vlanListBox.innerHTML = `<div class="diag-detail">暂无已保存的虚拟内网/手动设备地址</div>`;
    } else {
      vlanListBox.innerHTML = manualList.map(addr => `
        <div class="self-card" style="padding:8px 10px;gap:8px">
          <div style="min-width:0;flex:1"><code style="font-size:12.5px">${esc(addr)}</code></div>
          <button type="button" class="btn btn-ghost btn-sm" data-del-manual="${esc(addr)}">移除</button>
        </div>
      `).join("");
      vlanListBox.querySelectorAll("[data-del-manual]").forEach(btn => {
        btn.addEventListener("click", async () => {
          try {
            await api.removeManualPeer(btn.dataset.delManual);
            renderWan();
            toast(`已移除 ${btn.dataset.delManual}`);
          } catch (err) {
            toast(`移除失败：${err.message}`);
          }
        });
      });
    }
  }

  // Active cross-network sessions (HTTPS tunnel + legacy WAN if any)
  const tunSessions = Array.isArray(t.sessions) ? t.sessions : [];
  const legacySessions = Array.isArray(api.wanStatus?.sessions)
    ? api.wanStatus.sessions.filter(s => s && s.device_id && !tunSessions.some(ts => ts.device_id === s.device_id))
    : [];
  const sessions = [...tunSessions, ...legacySessions];
  if ($("wanSessionCount")) $("wanSessionCount").textContent = String(sessions.length);
  const sBox = $("wanSessionsList");
  if (sBox) {
    if (!sessions.length) {
      sBox.innerHTML = `<div class="diag-detail">暂无活跃跨网会话</div>`;
    } else {
      sBox.innerHTML = sessions.map(s => {
        const isTunnel = s.transport === "tunnel";
        const pill = isTunnel
          ? `<span class="pill-badge pill-ok">HTTPS 隧道</span>`
          : (s.transport === "p2p"
            ? `<span class="pill-badge pill-ok">P2P 直连</span>`
            : `<span class="pill-badge pill-wan">密文中继</span>`);
        const trustPill = s.trusted
          ? `<span class="pill-badge pill-ok">已信任</span>`
          : `<span class="pill-badge pill-warn">待核对指纹</span>`;
        const sub = isTunnel
          ? (s.role === "host_client" ? "已连入本机隧道" : esc(s.base_url || ""))
          : `会话 ${esc((s.session_id || "").slice(0, 8))}…`;
        return `
          <div class="self-card" style="padding:10px 12px;gap:8px">
            <div style="min-width:0;flex:1">
              <div class="device-name">${osIcon(s.os)} ${esc(s.device_name || s.device_id)} ${pill} ${trustPill}</div>
              <div class="self-ip" style="word-break:break-all">${sub}</div>
            </div>
            <div style="display:flex;gap:6px;flex-shrink:0">
              <button class="btn btn-primary btn-sm" data-wan-open="${esc(s.device_id)}">进入对话</button>
              <button class="btn btn-danger btn-sm" data-wan-disc="${esc(s.device_id)}" data-wan-kind="${isTunnel ? "tunnel" : "wan"}">断开</button>
            </div>
          </div>
        `;
      }).join("");
      sBox.querySelectorAll("[data-wan-open]").forEach(btn => {
        btn.addEventListener("click", () => {
          state.selectedPeerId = btn.dataset.wanOpen;
          state.unreadByPeer.delete(state.selectedPeerId);
          switchView("transfer");
          renderPeers();
          renderHeader();
          renderTimeline();
        });
      });
      sBox.querySelectorAll("[data-wan-disc]").forEach(btn => {
        btn.addEventListener("click", async () => {
          try {
            if (btn.dataset.wanKind === "tunnel") await api.disconnectTunnel(btn.dataset.wanDisc);
            else await api.disconnectWan(btn.dataset.wanDisc);
            renderPeers();
            renderHeader();
            renderWan();
            toast("已断开跨网会话");
          } catch (err) {
            toast(`断开失败：${err.message}`);
          }
        });
      });
    }
  }
}

async function refreshWan() {
  if (!api.mockMode) {
    await Promise.allSettled([api.getTunnelStatus(), api.getPeers()]);
  }
  renderPeers();
  renderWan();
}

function renderSettings() {
  $("ownFingerprint").textContent = api.me.fingerprint || "—";
  if (document.activeElement !== $("setDeviceName")) {
    $("setDeviceName").value = api.me.device_name || "";
  }
  if (document.activeElement !== $("setDownloadDir")) {
    $("setDownloadDir").value = api.me.download_dir || "";
  }
  $("selfName").textContent = api.me.device_name || "本机设备";
  $("selfIp").textContent = `${api.me.ip || "127.0.0.1"} · TLS 1.3`;

  const trusted = api.trusted.length
    ? api.trusted
    : api.peers.filter(p => p.trusted);

  $("trustedList").innerHTML = trusted.length
    ? trusted.map(p => {
        const peerMatch = api.peers.find(x => x.device_id === p.device_id);
        const os = p.os || peerMatch?.os || "Darwin";
        const fpDisplay = formatFingerprint(p.fingerprint || p.formatted_fp || "");
        const pinned = api.isPeerPinned(p.device_id);
        return `
          <div class="self-card" style="padding:10px 12px;gap:8px">
            <div style="min-width:0;flex:1">
              <div class="device-name">${osIcon(os)} ${esc(p.device_name || p.device_id)}</div>
              <div class="self-ip">${esc(fpDisplay.slice(0, 29))}…</div>
            </div>
            <div style="display:flex;gap:6px;flex-shrink:0">
              <button class="btn btn-secondary btn-sm" data-toggle-pin="${esc(p.device_id)}" data-next-pinned="${pinned ? "0" : "1"}">${pinned ? "取消固定" : "固定到侧边栏"}</button>
              <button class="btn btn-danger btn-sm" data-revoke="${esc(p.device_id)}">撤销信任</button>
            </div>
          </div>
        `;
      }).join("")
    : `<div class="diag-detail">暂无已信任设备</div>`;

  $("trustedList").querySelectorAll("[data-toggle-pin]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.togglePin;
      const nextPinned = btn.dataset.nextPinned === "1";
      btn.disabled = true;
      try {
        await api.setPeerPinned(id, nextPinned);
        toast(nextPinned ? "已固定到侧边栏" : "已取消固定");
        renderPeers();
        renderHeader();
        renderTimeline();
        renderSettings();
      } catch (err) {
        btn.disabled = false;
        toast(`操作失败：${err.message}`);
      }
    });
  });

  $("trustedList").querySelectorAll("[data-revoke]").forEach(btn => {
    btn.addEventListener("click", async () => {
      try {
        await api.revokePeer(btn.dataset.revoke);
        toast("已撤销该设备信任");
        renderPeers();
        renderHeader();
        renderTimeline();
        renderSettings();
      } catch (err) {
        toast(`撤销失败：${err.message}`);
      }
    });
  });
}

async function refreshDiagnostics() {
  const diag = await api.getDiagnostics();
  state.lastDiag = diag;
  renderDiagnostics(diag, {
    diagGrid: $("diagGrid"),
    diagLogs: $("diagLogs"),
    navDiagBadge: $("navDiagBadge"),
    healthDot: $("healthDot"),
    healthText: $("healthText"),
    appBanner: $("appBanner"),
    bannerTitle: $("bannerTitle"),
    bannerMsg: $("bannerMsg"),
  }, (_id, nowIgnored) => {
    toast(nowIgnored ? "已忽略该项警告（可随时恢复提醒）" : "已恢复该项警告提醒");
  });
}

let pairModalSeq = 0;

async function openPairModal(selfOnly = false) {
  const reqSeq = ++pairModalSeq;
  const peer = selectedPeer();
  $("modalOwnFp").textContent = api.me.fingerprint || "—";
  const confirmBtn = $("btnConfirmTrust");
  const revokeBtn = $("btnRevokeInModal");
  const desc = $("pairDesc");
  state.pairingSession = null;
  desc.className = "pair-alert";
  confirmBtn.textContent = "确认指纹一致并信任";
  confirmBtn.disabled = false;
  if (revokeBtn) {
    revokeBtn.style.display = "none";
    revokeBtn.disabled = false;
  }

  if (selfOnly || !peer) {
    $("modalRemoteFp").textContent = peer ? (peer.fingerprint || "点击「立即配对」获取对方实时证书") : "尚未选择对方设备";
    desc.textContent = "请在对方设备上核对本机公钥指纹，确认一致后即可免密加密互通。";
    confirmBtn.style.display = "none";
    $("pairModal").classList.add("show");
    return;
  }

  if (api.mockMode) {
    $("modalRemoteFp").textContent = peer.fingerprint;
    if (peer.trusted) {
      desc.className = "pair-alert ok";
      desc.textContent = "对方指纹与本机保存记录一致（已信任）。请确保对方也已信任本机。";
      confirmBtn.style.display = "none";
      if (revokeBtn) {
        revokeBtn.style.display = "";
        revokeBtn.textContent = "撤销信任";
      }
      state.pairingSession = { peer, fingerprint: peer.fingerprint, mode: "trusted" };
    } else {
      desc.textContent = "请确认两端显示的指纹完全一致，确认后该设备将长期免密加密互通。";
      confirmBtn.style.display = "";
      confirmBtn.disabled = false;
      state.pairingSession = { peer, fingerprint: peer.fingerprint, mode: "trust" };
    }
    $("pairModal").classList.add("show");
    return;
  }

  if (peer.online === false) {
    $("modalRemoteFp").textContent = formatFingerprint(peer.fingerprint);
    desc.className = "pair-alert";
    desc.textContent = "该设备当前离线，显示的是本机保存的已信任指纹。上线后可重新实时核对。";
    confirmBtn.style.display = "none";
    confirmBtn.disabled = true;
    if (revokeBtn) {
      revokeBtn.style.display = "";
      revokeBtn.textContent = "撤销信任";
    }
    state.pairingSession = { peer, fingerprint: peer.fingerprint, mode: "trusted" };
    $("pairModal").classList.add("show");
    return;
  }

  // Real backend: inspect live TLS certificate of peer
  $("modalRemoteFp").textContent = "正在读取对方 TLS 1.3 证书…";
  desc.textContent = `正在与 ${peer.device_name} 建立 TLS 握手并校验身份指纹…`;
  confirmBtn.style.display = "";
  confirmBtn.disabled = true;
  confirmBtn.textContent = "正在读取证书…";
  $("pairModal").classList.add("show");

  try {
    const info = await api.inspectPeer(peer);
    if (reqSeq !== pairModalSeq) return;
    const formatted = formatFingerprint(info.fingerprint);
    $("modalRemoteFp").textContent = formatted;
    if (info.changed) {
      desc.className = "pair-alert danger";
      desc.textContent = "警告：对方公钥指纹已发生变化（通常是对方重装了软件或重置了密钥）。请当面核对上方指纹，确认安全后先点击「撤销旧信任」，即可重新信任。";
      confirmBtn.style.display = "none";
      confirmBtn.disabled = true;
      if (revokeBtn) {
        revokeBtn.style.display = "";
        revokeBtn.textContent = "撤销旧信任";
      }
      state.pairingSession = { peer, fingerprint: info.fingerprint, mode: "changed" };
    } else if (info.trusted) {
      desc.className = "pair-alert ok";
      desc.textContent = "对方指纹与本机保存记录一致（已信任）。请确保对方也已信任本机。";
      confirmBtn.style.display = "none";
      confirmBtn.disabled = true;
      if (revokeBtn) {
        revokeBtn.style.display = "";
        revokeBtn.textContent = "撤销信任";
      }
      state.pairingSession = { peer, fingerprint: info.fingerprint, mode: "trusted" };
    } else {
      desc.className = "pair-alert";
      desc.textContent = "请当面或通过可信渠道逐组比对上方指纹，确认完全一致后点击信任。";
      state.pairingSession = { peer, fingerprint: info.fingerprint, mode: "trust" };
      confirmBtn.style.display = "";
      confirmBtn.textContent = "确认指纹一致并信任";
      confirmBtn.disabled = false;
    }
  } catch (err) {
    if (reqSeq !== pairModalSeq) return;
    $("modalRemoteFp").textContent = "无法读取对方指纹";
    desc.className = "pair-alert danger";
    desc.textContent = `核对失败：${err.message}`;
    confirmBtn.style.display = "none";
    confirmBtn.disabled = true;
  }
}

async function handleFilesUpload(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const peer = selectedPeer();
  if (!peer) return toast("请先选择要发送的目标设备");
  if (peer.online === false) return toast(`「${peer.device_name}」当前离线，上线后即可发送`);

  if (api.mockMode) {
    if (api.scenario === "backend_offline") {
      return toast("后端服务未连接，请先点击顶部「一键诊断」");
    }
    for (const f of files) {
      api.messages.push({
        id: "f" + Math.random().toString(36).slice(2),
        peer_id: peer.device_id,
        direction: "sent",
        type: "file",
        filename: f.name,
        size: f.size || 2048,
        receivedBytes: Math.round((f.size || 2048) * 0.35),
        status: api.scenario === "disk_full" ? "error" : "uploading",
        error: api.scenario === "disk_full" ? "接收端磁盘空间不足 (HTTP 507)" : "",
        speedMbps: 48.2,
        etaSec: 4,
        sha256: "e3b0c44298fc1c14",
        time: new Date().toTimeString().slice(0, 5),
      });
    }
    renderTimeline();
    return;
  }

  if (api.backendOffline) {
    return toast("后端服务未连接，请先点击顶部「重试连接」或「一键诊断」");
  }
  if (!peer.trusted) {
    toast("请先核对并信任对方设备指纹");
    openPairModal(false);
    return;
  }
  maybeRequestNotificationPermission();

  for (const f of files) {
    const relPath = f.webkitRelativePath || f.name;
    try {
      await api.uploadFile(peer, f, relPath, state.conflict, () => {
        if (state.view === "transfer") renderTimeline();
      });
    } catch (err) {
      if (isIntegrityError(err.message)) {
        showIntegrityAlert(f.name, err.message);
      } else {
        toast(`${f.name} 发送失败：${err.message}`);
      }
    }
  }
  renderTimeline();
}

function bindEvents() {
  window.addEventListener("resize", () => moveNavLens(false));
  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("btnHealthChip").addEventListener("click", () => switchView("diagnostics"));
  $("btnBannerDiag").addEventListener("click", () => switchView("diagnostics"));
  $("btnBannerRetry").addEventListener("click", async () => {
    if (api.mockMode) {
      if (api.scenario === "backend_offline") {
        $("demoScenario").value = "normal";
        api.setScenario("normal");
      }
      await refreshDiagnostics();
      toast("已重新连接后端服务");
      return;
    }
    toast("正在尝试重新连接本地后端…");
    const res = await api.init();
    applyModeChrome();
    renderPeers();
    renderHeader();
    renderTimeline();
    renderSettings();
    renderWan();
    await refreshDiagnostics();
    toast(res.online ? "已重新连接后端服务" : "后端仍未响应，请查看诊断中心");
  });

  $("btnThemeToggle").addEventListener("click", () => {
    const next = state.themeMode === "auto" ? "light" : state.themeMode === "light" ? "dark" : "auto";
    applyTheme(next);
    toast(`主题已切换：${next === "auto" ? "跟随系统" : next === "light" ? "浅色" : "深色"}`);
  });
  document.querySelectorAll("[data-render-set]").forEach(btn => {
    btn.addEventListener("click", () => {
      applyRenderMode(btn.dataset.renderSet);
      refreshDiagnostics();
      toast(`渲染模式已切换：${btn.textContent}`);
    });
  });
  document.querySelectorAll("[data-theme-set]").forEach(btn => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeSet));
  });

  $("demoScenario").addEventListener("change", async (e) => {
    api.setScenario(e.target.value);
    await refreshDiagnostics();
  });

  $("btnRunDiag").addEventListener("click", async () => {
    api.addLog("diagnostics: manual full self-check triggered");
    await refreshDiagnostics();
    toast("诊断体检已完成");
  });

  $("btnCopyDiagReport").addEventListener("click", async () => {
    if (!state.lastDiag) await refreshDiagnostics();
    const report = buildSanitizedReport(state.lastDiag);
    try {
      await navigator.clipboard.writeText(report);
      toast("已复制脱敏诊断报告，可直接发给开发者定位");
    } catch {
      toast("已生成诊断报告（请从日志框复制）");
    }
  });

  $("conflictSelect").value = state.conflict;
  $("conflictSelect").addEventListener("change", (e) => {
    state.conflict = e.target.value;
    localStorage.setItem("landrop-conflict-policy", state.conflict);
    toast(`同名文件策略：${e.target.options[e.target.selectedIndex].text}`);
  });

  const sendText = async () => {
    const ta = $("msgInput");
    const text = ta.value.trim();
    if (!text) return;
    if (api.mockMode && api.scenario === "backend_offline") {
      return toast("后端服务未连接，请先点击顶部「一键诊断」");
    }
    if (!api.mockMode && api.backendOffline) {
      return toast("后端服务未连接，请先点击顶部「重试连接」");
    }
    const peer = selectedPeer();
    if (!peer) return toast("请先选择目标设备");
    if (peer.online === false) return toast(`「${peer.device_name}」当前离线，上线后即可发送`);
    if (!api.mockMode && !peer.trusted) {
      toast("请先核对并信任对方设备指纹");
      openPairModal(false);
      return;
    }
    maybeRequestNotificationPermission();
    try {
      await api.sendClipboard(peer, text);
      ta.value = "";
      renderTimeline();
    } catch (err) {
      toast(`发送失败：${err.message}`);
    }
  };

  $("btnSendMsg").addEventListener("click", sendText);
  $("msgInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      sendText();
    }
  });

  $("btnPickFile").addEventListener("click", () => $("fileInput").click());
  $("fileInput").addEventListener("change", (e) => {
    handleFilesUpload(e.target.files);
    e.target.value = "";
  });

  // Dynamic folder picker (without modifying index.html)
  $("btnPickFolder").addEventListener("click", () => {
    const input = document.createElement("input");
    input.type = "file";
    input.multiple = true;
    input.webkitdirectory = true;
    input.setAttribute("directory", "");
    input.onchange = () => handleFilesUpload(input.files);
    input.click();
  });

  const dz = $("dropZone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    handleFilesUpload(e.dataTransfer?.files);
  });

  $("btnVerifyPeer").addEventListener("click", () => openPairModal(false));
  $("btnOpenPairSelf").addEventListener("click", () => openPairModal(true));
  $("btnClosePair").addEventListener("click", () => {
    pairModalSeq++;
    $("pairModal").classList.remove("show");
  });
  $("btnCancelPair").addEventListener("click", () => {
    pairModalSeq++;
    $("pairModal").classList.remove("show");
  });
  $("btnCloseIntegrity")?.addEventListener("click", () => $("integrityModal").classList.remove("show"));
  $("btnOkIntegrity")?.addEventListener("click", () => $("integrityModal").classList.remove("show"));

  $("btnClearChat")?.addEventListener("click", () => {
    const peer = selectedPeer();
    if (!peer) return;
    openConfirmModal({
      title: "清空当前设备对话",
      desc: `仅清除与「${peer.device_name}」的聊天与传输记录，不会删除已接收的文件，也不会影响其他设备。`,
      okText: "清空记录",
      onConfirm: async () => {
        try {
          await api.clearPeerHistory(peer.device_id);
          renderHeader();
          renderTimeline();
          toast("已清空该设备对话记录");
        } catch (err) {
          toast(`清空失败：${err.message}`);
        }
      },
    });
  });

  $("btnLightboxClose")?.addEventListener("click", closeLightbox);
  $("imgLightbox")?.addEventListener("click", (e) => {
    if (e.target === $("imgLightbox")) closeLightbox();
  });
  $("btnLightboxReveal")?.addEventListener("click", async () => {
    if (!lightboxRevealRel) return;
    try {
      await api.openFolder("downloads", lightboxRevealRel);
      toast("已在系统文件管理器中定位该文件");
    } catch (err) {
      toast(err.message || "无法定位该文件");
    }
  });

  $("btnCloseConfirm")?.addEventListener("click", closeConfirmModal);
  $("btnCancelConfirm")?.addEventListener("click", closeConfirmModal);
  $("confirmModal")?.addEventListener("click", (e) => {
    if (e.target === $("confirmModal")) closeConfirmModal();
  });
  $("btnOkConfirm")?.addEventListener("click", async () => {
    const cb = confirmCallback;
    closeConfirmModal();
    if (typeof cb === "function") await cb();
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if ($("imgLightbox")?.classList.contains("show")) closeLightbox();
      else if ($("confirmModal")?.classList.contains("show")) closeConfirmModal();
    }
  });

  // Integrated macOS native window dragging & double-click zoom (DSH-style titlebar)
  const macBridge = window.webkit?.messageHandlers?.landropWindow;
  if (macBridge) {
    const isInteractive = (el) => !!el?.closest("button, a, input, select, textarea, [role='button']");
    const bindMacDrag = (el, topOnlyPx = 0) => {
      if (!el) return;
      el.addEventListener("mousedown", (e) => {
        if (e.button !== 0 || isInteractive(e.target)) return;
        if (topOnlyPx > 0 && e.clientY > topOnlyPx) return;
        macBridge.postMessage("drag");
      });
      el.addEventListener("dblclick", (e) => {
        if (isInteractive(e.target)) return;
        if (topOnlyPx > 0 && e.clientY > topOnlyPx) return;
        macBridge.postMessage("zoom");
      });
    };
    bindMacDrag(document.querySelector(".sidebar"), 46);
    bindMacDrag(document.querySelector(".brand-bar"));
    bindMacDrag(document.querySelector(".main-header"));
  }
  $("btnRevokeInModal")?.addEventListener("click", async () => {
    const session = state.pairingSession;
    const peer = session?.peer || selectedPeer();
    const revokeBtn = $("btnRevokeInModal");
    if (!peer || !revokeBtn) return;
    revokeBtn.disabled = true;
    try {
      await api.revokePeer(peer.device_id);
      renderPeers();
      renderHeader();
      renderSettings();
      if (session?.mode === "changed") {
        toast("已撤销旧信任，请核对上方新指纹后点击信任");
        await openPairModal(false);
      } else {
        pairModalSeq++;
        $("pairModal").classList.remove("show");
        toast("已撤销该设备信任");
      }
    } catch (err) {
      revokeBtn.disabled = false;
      toast(`撤销失败：${err.message}`);
    }
  });
  $("btnConfirmTrust").addEventListener("click", async () => {
    const session = state.pairingSession;
    const peer = session?.peer || selectedPeer();
    const btn = $("btnConfirmTrust");
    if (!peer || session?.mode !== "trust") return;
    btn.disabled = true;
    btn.textContent = "正在保存信任…";
    try {
      await api.trustPeer(peer, session.fingerprint || peer.fingerprint);
      pairModalSeq++;
      $("pairModal").classList.remove("show");
      renderPeers();
      renderHeader();
      renderSettings();
      toast("已保存设备公钥指纹，后续自动加密互通");
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "确认指纹一致并信任";
      toast(`信任失败：${err.message}`);
    }
  });

  $("btnRefreshPeers").addEventListener("click", async () => {
    try {
      await api.discover();
      renderPeers();
      renderHeader();
      toast("已重新扫描局域网与热点网关");
    } catch (err) {
      toast(`扫描失败：${err.message}`);
    }
  });

  $("btnOpenDownloads").addEventListener("click", async () => {
    try {
      await api.openFolder("downloads");
      toast("已打开接收目录");
    } catch (err) {
      toast(err.message || "无法打开接收目录");
    }
  });

  // Scheme D: Pluggable HTTPS Tunnel
  $("btnToggleTunnel")?.addEventListener("click", async () => {
    const t = api.tunnelStatus || {};
    const mState = t.managed_tunnel_state || t.tunnel_state || "stopped";
    try {
      if (mState === "running") {
        await api.stopTunnel();
        toast("已关闭临时 HTTPS 隧道");
      } else {
        await api.startTunnel();
        toast("正在启动 HTTP/2 HTTPS 隧道（兼容 Clash TUN）…");
      }
      renderWan();
    } catch (err) {
      toast(`操作失败：${err.message}`);
    }
  });

  $("btnCopyTunnelLink")?.addEventListener("click", async () => {
    const link = (api.tunnelStatus?.share_url || "").trim();
    if (!link) return toast("请先开启跨网入口或保存自定义 HTTPS 地址");
    try {
      if (navigator.clipboard) await navigator.clipboard.writeText(link);
      toast("已复制 HTTPS 隧道连接链接");
    } catch {
      toast("请手动选中链接复制");
    }
  });

  $("btnSaveCustomTunnel")?.addEventListener("click", async () => {
    const raw = ($("tunnelCustomUrl")?.value || "").trim();
    try {
      await api.saveCustomTunnel(raw);
      renderWan();
      toast(raw ? "已保存自定义 HTTPS 入口并生成二维码" : "已清除自定义入口");
    } catch (err) {
      toast(`保存失败：${err.message}`);
    }
  });

  $("btnConnectTunnel")?.addEventListener("click", async () => {
    const link = ($("tunnelPeerUrl")?.value || "").trim();
    if (!link) return toast("请粘贴对方的 HTTPS 隧道链接或 landrop://...");
    const btn = $("btnConnectTunnel");
    btn.disabled = true;
    toast("正在校验设备签名并建立 HTTPS 隧道连接…");
    try {
      const res = await api.connectTunnel(link);
      $("tunnelPeerUrl").value = "";
      renderPeers();
      renderHeader();
      renderWan();
      const name = res?.peer?.device_name || "远程设备";
      toast(`已连接「${name}」，请核对指纹完成双向信任`);
    } catch (err) {
      toast(`连接失败：${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  // Scheme B: Virtual LAN (Tailscale / EasyTier / ZeroTier)
  $("btnAddVlanPeer")?.addEventListener("click", async () => {
    const addr = ($("vlanPeerAddr")?.value || "").trim();
    if (!addr) return toast("请输入对方虚拟局域网 IP:端口，如 100.85.12.34:8765");
    const btn = $("btnAddVlanPeer");
    btn.disabled = true;
    try {
      const res = await api.addManualPeer(addr);
      $("vlanPeerAddr").value = "";
      renderPeers();
      renderHeader();
      renderWan();
      toast(`已添加设备：${res?.peer?.device_name || addr}`);
    } catch (err) {
      toast(`添加失败：${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  $("btnSaveSettings").addEventListener("click", async () => {
    const device_name = $("setDeviceName").value.trim();
    const download_dir = $("setDownloadDir").value.trim();
    try {
      await api.saveSettings({ device_name, download_dir });
      renderSettings();
      toast("设置已保存");
    } catch (err) {
      toast(`保存失败：${err.message}`);
    }
  });

  // Finder Shared Box events
  $("btnFinderBack").addEventListener("click", () => {
    if (state.finder.path.length > 0) {
      state.finder.path.pop();
      if (state.finder.source === "local" && !api.mockMode) refreshSharedData();
      else renderShared();
    }
  });
  document.querySelectorAll("#finderSourceSeg button").forEach(btn => {
    btn.addEventListener("click", () => {
      state.finder.source = btn.dataset.source;
      state.finder.path = [];
      refreshSharedData();
    });
  });
  document.querySelectorAll("#finderViewSeg button").forEach(btn => {
    btn.addEventListener("click", () => {
      state.finder.layout = btn.dataset.layout;
      localStorage.setItem("landrop-finder-layout", state.finder.layout);
      renderShared();
    });
  });
  $("finderSearch").addEventListener("input", (e) => {
    state.finder.query = e.target.value;
    renderShared();
  });
  $("btnCustomSharedPath").addEventListener("click", () => {
    $("inputSharedAlias").value = "";
    $("inputSharedPath").value = "";
    $("sharedPathModal").classList.add("show");
  });
  $("btnCloseSharedPath").addEventListener("click", () => $("sharedPathModal").classList.remove("show"));
  $("btnCancelSharedPath").addEventListener("click", () => $("sharedPathModal").classList.remove("show"));
  $("btnConfirmSharedPath").addEventListener("click", async () => {
    const alias = $("inputSharedAlias").value.trim();
    const rawPath = $("inputSharedPath").value.trim();
    if (!rawPath) return toast("请输入要共享的目录路径");
    try {
      const newRoot = await api.addSharedRoot(alias, rawPath);
      saveCustomSharedRoots();
      state.finder.source = "local";
      if (newRoot?.id) state.finder.rootId = newRoot.id;
      state.finder.path = [];
      $("sharedPathModal").classList.remove("show");
      await refreshSharedData();
      toast(`已添加共享路径：${newRoot?.name || alias || rawPath}`);
    } catch (err) {
      toast(`添加失败：${err.message}`);
    }
  });

  // Wallpaper & Glass controls
  $("btnUploadBg").addEventListener("click", () => $("bgFileInput").click());
  $("bgFileInput").addEventListener("change", (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      state.bgCustomData = String(reader.result || "");
      state.bgPreset = "custom";
      try {
        localStorage.setItem("landrop-bg-custom", state.bgCustomData);
        localStorage.setItem("landrop-bg-preset", "custom");
      } catch {
        toast("图片较大，仅本次会话生效（建议 2MB 以内）");
      }
      applyBackground();
      toast("已应用自定义背景图片");
    };
    reader.readAsDataURL(file);
    e.target.value = "";
  });
  $("rangeAlpha").addEventListener("input", (e) => {
    state.glassAlpha = Number(e.target.value);
    localStorage.setItem("landrop-glass-alpha", String(state.glassAlpha));
    applyBackground();
  });
  $("rangeBlur").addEventListener("input", (e) => {
    state.glassBlur = Number(e.target.value);
    localStorage.setItem("landrop-glass-blur", String(state.glassBlur));
    applyBackground();
  });
  $("rangeScrim").addEventListener("input", (e) => {
    state.bgScrim = Number(e.target.value);
    localStorage.setItem("landrop-bg-scrim", String(state.bgScrim));
    applyBackground();
  });
  $("btnResetBg").addEventListener("click", () => {
    state.bgPreset = "default";
    state.bgCustomData = "";
    state.glassAlpha = 22;
    state.glassBlur = 18;
    state.bgScrim = 6;
    localStorage.removeItem("landrop-bg-custom");
    localStorage.setItem("landrop-bg-preset", "default");
    localStorage.setItem("landrop-glass-alpha", "22");
    localStorage.setItem("landrop-glass-blur", "18");
    localStorage.setItem("landrop-bg-scrim", "6");
    applyRenderMode("auto");
    toast("已恢复默认液态玻璃参数");
  });
}

// Smooth mock progress ticker (Mock mode only)
setInterval(() => {
  if (!api.mockMode) return;
  let changed = false;
  for (const m of api.messages) {
    if (m.type === "file" && m.status === "uploading" && api.scenario !== "backend_offline") {
      m.receivedBytes = Math.min(m.size, m.receivedBytes + Math.max(1, Math.round(m.size * 0.04)));
      if (m.receivedBytes >= m.size) {
        m.status = "done";
        m.etaSec = 0;
      } else {
        m.etaSec = Math.max(1, Math.round((m.size - m.receivedBytes) / (42 * 1024 * 1024)));
      }
      changed = true;
    }
  }
  if (changed && state.view === "transfer") renderTimeline();
}, 1400);

// Real backend polling (every 3s): peers, history, health — keeps existing peers on failure
let pollBusy = false;
async function pollBackend() {
  if (api.mockMode || pollBusy) return;
  pollBusy = true;
  const wasOffline = api.backendOffline;
  try {
    await api.getHealth();
    await Promise.all([api.getPeers(), api.getHistory()]);
    syncUnreadCounts();
    if (wasOffline) {
      await Promise.allSettled([api.getLocalConfig(), api.getSharedRoots(), api.getWanStatus(), api.getTunnelStatus()]);
      applyModeChrome();
      renderSettings();
      renderWan();
      await refreshDiagnostics();
    }
    renderPeers();
    renderHeader();
    if (state.view === "transfer") renderTimeline();
    if (state.view === "wan") {
      await api.getTunnelStatus();
      renderWan();
    }
  } catch (err) {
    api.backendOffline = true;
    api.lastError = err?.message || "后端心跳超时";
    // Smoothly show offline banner without clearing api.peers
    await refreshDiagnostics();
    renderHeader();
  } finally {
    pollBusy = false;
  }
}

async function bootstrap() {
  hydrateStaticIcons();
  applyTheme(state.themeMode);
  applyRenderMode(state.renderMode);
  bindEvents();

  await api.init();
  syncUnreadCounts();
  if (api.mockMode) {
    loadSavedSharedRoots();
  }

  applyModeChrome();
  requestAnimationFrame(() => moveNavLens(false));
  renderPeers();
  renderHeader();
  renderTimeline();
  renderShared();
  renderWan();
  renderSettings();
  await refreshDiagnostics();

  if (!api.mockMode) {
    setInterval(pollBackend, 3000);
  }
  window.__landropReady = true;
}

bootstrap();
