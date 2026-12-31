/**
 * Built-in Diagnostics Renderer & Sanitized Report Builder
 * Always works inside the GUI even when backend is completely down.
 */

const STATUS_LABEL = {
  ok: { text: "正常", cls: "pill-ok" },
  warn: { text: "警告", cls: "pill-warn" },
  error: { text: "异常", cls: "pill-danger" },
};

export function renderDiagnostics(diag, els) {
  const { diagGrid, diagLogs, navDiagBadge, healthDot, healthText, appBanner, bannerTitle, bannerMsg } = els;

  diagGrid.innerHTML = diag.checks.map(item => {
    const st = STATUS_LABEL[item.status] || STATUS_LABEL.ok;
    return `
      <div class="diag-item">
        <div class="diag-item-head">
          <span>${esc(item.title)}</span>
          <span class="pill-badge ${st.cls}">${st.text}</span>
        </div>
        <div class="diag-detail">${esc(item.detail)}</div>
        ${item.fix ? `<div class="diag-fix">${esc(item.fix)}</div>` : ""}
      </div>
    `;
  }).join("");

  diagLogs.textContent = diag.logs.join("\n");

  const badge = STATUS_LABEL[diag.overall] || STATUS_LABEL.ok;
  navDiagBadge.className = `pill-badge ${badge.cls}`;
  navDiagBadge.textContent = badge.text;

  if (diag.overall === "error") {
    healthDot.style.background = "var(--danger)";
    healthText.textContent = "发现异常 · 点击排查";
    const firstErr = diag.checks.find(c => c.status === "error");
    appBanner.className = "app-banner danger show";
    bannerTitle.textContent = firstErr ? firstErr.title : "服务异常";
    bannerMsg.textContent = firstErr ? firstErr.detail : "请打开诊断中心查看详情";
  } else if (diag.overall === "warn") {
    healthDot.style.background = "var(--warn)";
    healthText.textContent = "降级运行中 · 可用";
    const firstWarn = diag.checks.find(c => c.status === "warn");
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
  const lines = [
    `LanDrop 脱敏诊断报告 (${new Date().toISOString()})`,
    `整体状态: ${diag.overall.toUpperCase()}`,
    `前端环境: ${navigator.platform || "unknown"} / ${navigator.language || "zh-CN"}`,
    "--- 检查项 ---",
    ...diag.checks.map(c => `[${c.status.toUpperCase()}] ${c.title}: ${c.detail}`),
    "--- 最近日志 ---",
    ...diag.logs.slice(0, 15),
  ];
  return lines.join("\n");
}

function esc(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}
