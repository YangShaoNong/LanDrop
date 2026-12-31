/**
 * Built-in Diagnostics Renderer & Sanitized Report Builder
 * - Always works inside the GUI even when backend is completely down.
 * - Supports per-warning Ignore / Restore toggles (persisted in localStorage).
 * - True errors ("error") cannot be ignored so real faults are never hidden.
 */

const IGNORED_STORAGE_KEY = "landrop-diag-ignored";

const STATUS_LABEL = {
  ok: { text: "正常", cls: "pill-ok" },
  warn: { text: "警告", cls: "pill-warn" },
  error: { text: "异常", cls: "pill-danger" },
  ignored: { text: "已忽略", cls: "pill-neutral" },
};

export function getIgnoredWarnings() {
  try {
    const raw = localStorage.getItem(IGNORED_STORAGE_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return new Set(Array.isArray(arr) ? arr.map(String) : []);
  } catch {
    return new Set();
  }
}

export function toggleIgnoredWarning(id) {
  const set = getIgnoredWarnings();
  const key = String(id);
  if (set.has(key)) set.delete(key);
  else set.add(key);
  try {
    localStorage.setItem(IGNORED_STORAGE_KEY, JSON.stringify([...set]));
  } catch {}
  return set.has(key);
}

export function effectiveOverall(diag, ignoredSet = getIgnoredWarnings()) {
  const activeChecks = (diag.checks || []).filter(c => !(c.status === "warn" && ignoredSet.has(c.id)));
  if (activeChecks.some(c => c.status === "error")) return "error";
  if (activeChecks.some(c => c.status === "warn")) return "warn";
  return "ok";
}

export function renderDiagnostics(diag, els, onToggleIgnore) {
  const { diagGrid, diagLogs, navDiagBadge, healthDot, healthText, appBanner, bannerTitle, bannerMsg } = els;
  const ignored = getIgnoredWarnings();
  const overall = effectiveOverall(diag, ignored);

  diagGrid.innerHTML = (diag.checks || []).map(item => {
    const isIgnored = item.status === "warn" && ignored.has(item.id);
    const st = isIgnored ? STATUS_LABEL.ignored : (STATUS_LABEL[item.status] || STATUS_LABEL.ok);
    const toggleBtn = item.status === "warn"
      ? `<div style="display:flex;justify-content:flex-end;margin-top:4px">
           <button class="btn btn-ghost btn-sm" data-diag-ignore="${esc(item.id)}" style="font-size:11.5px;padding:3px 8px">
             ${isIgnored ? "恢复提醒" : "忽略此提醒"}
           </button>
         </div>`
      : "";
    return `
      <div class="diag-item" style="${isIgnored ? "opacity:0.62" : ""}">
        <div class="diag-item-head">
          <span>${esc(item.title)}</span>
          <span class="pill-badge ${st.cls}">${st.text}</span>
        </div>
        <div class="diag-detail">${esc(item.detail)}</div>
        ${!isIgnored && item.fix ? `<div class="diag-fix">${esc(item.fix)}</div>` : ""}
        ${toggleBtn}
      </div>
    `;
  }).join("");

  diagGrid.querySelectorAll("[data-diag-ignore]").forEach(btn => {
    btn.addEventListener("click", () => {
      const nowIgnored = toggleIgnoredWarning(btn.dataset.diagIgnore);
      renderDiagnostics(diag, els, onToggleIgnore);
      if (typeof onToggleIgnore === "function") onToggleIgnore(btn.dataset.diagIgnore, nowIgnored);
    });
  });

  diagLogs.textContent = (diag.logs || []).join("\n");

  const badge = STATUS_LABEL[overall] || STATUS_LABEL.ok;
  navDiagBadge.className = `pill-badge ${badge.cls}`;
  navDiagBadge.textContent = badge.text;

  if (overall === "error") {
    healthDot.style.background = "var(--danger)";
    healthText.textContent = "发现异常 · 点击排查";
    const firstErr = diag.checks.find(c => c.status === "error");
    appBanner.className = "app-banner danger show";
    bannerTitle.textContent = firstErr ? firstErr.title : "服务异常";
    bannerMsg.textContent = firstErr ? firstErr.detail : "请打开诊断中心查看详情";
  } else if (overall === "warn") {
    healthDot.style.background = "var(--warn)";
    healthText.textContent = "有可忽略提醒 · 可用";
    const firstWarn = diag.checks.find(c => c.status === "warn" && !ignored.has(c.id));
    appBanner.className = "app-banner warn show";
    bannerTitle.textContent = firstWarn ? firstWarn.title : "环境提醒";
    bannerMsg.textContent = firstWarn ? firstWarn.detail : "部分功能处于降级模式";
  } else {
    healthDot.style.background = "var(--ok)";
    healthText.textContent = "后端服务运行正常";
    appBanner.className = "app-banner";
  }
}

export function buildSanitizedReport(diag) {
  const ignored = getIgnoredWarnings();
  const overall = effectiveOverall(diag, ignored);
  const lines = [
    `LanDrop 脱敏诊断报告 (${new Date().toISOString()})`,
    `整体状态: ${overall.toUpperCase()}`,
    `前端环境: ${navigator.platform || "unknown"} / ${navigator.language || "zh-CN"}`,
    "--- 检查项 ---",
    ...(diag.checks || []).map(c => {
      const tag = c.status === "warn" && ignored.has(c.id) ? "WARN/IGNORED" : c.status.toUpperCase();
      return `[${tag}] ${c.title}: ${c.detail}`;
    }),
    "--- 最近日志 ---",
    ...(diag.logs || []).slice(0, 15),
  ];
  return lines.join("\n");
}

function esc(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}
