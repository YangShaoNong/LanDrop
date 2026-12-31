/**
 * LanDrop 3.0 — Minimalist Flat Vector Icon Set (SF Symbols / Lucide style)
 * Single-color stroke=currentColor, 1.75px rounded strokes, zero emoji inconsistency.
 */

const SVG = (paths, size = 16) =>
  `<svg class="ico" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;

export const ICONS = {
  transfer: (s = 16) => SVG(`<path d="M7 10h14l-4-4"/><path d="M17 14H3l4 4"/>`, s),
  wan: (s = 16) => SVG(`<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18"/>`, s),
  shared: (s = 16) => SVG(`<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>`, s),
  diagnostics: (s = 16) => SVG(`<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>`, s),
  settings: (s = 16) => SVG(`<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.09a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>`, s),

  theme: (s = 16) => SVG(`<circle cx="12" cy="12" r="9"/><path d="M12 3v18"/><path d="M12 8l5-3M12 13l7-4M12 18l5-3" stroke-width="1.3"/>`, s),
  refresh: (s = 15) => SVG(`<path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/>`, s),
  back: (s = 16) => SVG(`<path d="M15 18l-6-6 6-6"/>`, s),
  close: (s = 15) => SVG(`<path d="M18 6L6 18M6 6l12 12"/>`, s),
  plus: (s = 15) => SVG(`<path d="M12 5v14M5 12h14"/>`, s),
  grid: (s = 14) => SVG(`<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>`, s),
  list: (s = 14) => SVG(`<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>`, s),
  pin: (s = 13) => SVG(`<path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6a1 1 0 0 1 1-1h.5V3h-9v2H8a1 1 0 0 1 1 1z"/>`, s),

  /* Devices */
  mac: (s = 18) => SVG(`<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/>`, s),
  windows: (s = 18) => SVG(`<rect x="3" y="3" width="8" height="8" rx="1.2"/><rect x="13" y="3" width="8" height="8" rx="1.2"/><rect x="3" y="13" width="8" height="8" rx="1.2"/><rect x="13" y="13" width="8" height="8" rx="1.2"/>`, s),
  android: (s = 18) => SVG(`<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M11 18h2"/>`, s),

  /* File Types */
  folder: (s = 28) => SVG(`<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>`, s),
  image: (s = 28) => SVG(`<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="1.5"/><path d="M21 16l-5-5-6 6-2-2-5 5"/>`, s),
  video: (s = 28) => SVG(`<rect x="2.5" y="5" width="14" height="14" rx="2"/><path d="M16.5 10l5-3v10l-5-3z"/>`, s),
  archive: (s = 28) => SVG(`<rect x="3" y="4" width="18" height="5" rx="1.2"/><path d="M5 9v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9"/><path d="M10 13h4"/>`, s),
  design: (s = 28) => SVG(`<path d="M12 19l7-7 3 3-7 7-3-3z"/><path d="M18 13l-1.5-7.5L2 2l3.5 14.5L13 18l5-5z"/><circle cx="11" cy="11" r="1.5"/>`, s),
  doc: (s = 28) => SVG(`<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>`, s),
  file: (s = 20) => SVG(`<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/>`, s),
};

export function osIconSvg(os, size = 18) {
  const s = String(os || "").toLowerCase();
  if (s.includes("darwin") || s.includes("mac")) return ICONS.mac(size);
  if (s.includes("android")) return ICONS.android(size);
  if (s.includes("win")) return ICONS.windows(size);
  return ICONS.mac(size);
}

export function fileIconSvg(kind, size = 28) {
  if (kind === "folder") return ICONS.folder(size);
  if (kind === "image") return ICONS.image(size);
  if (kind === "video") return ICONS.video(size);
  if (kind === "archive") return ICONS.archive(size);
  if (kind === "design") return ICONS.design(size);
  if (kind === "doc") return ICONS.doc(size);
  return ICONS.file(size);
}
