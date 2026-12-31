/**
 * Pure-JS ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level L, Versions 1-12).
 * Zero external dependencies.
 */

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsCompute(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    for (let j = 0; j < ecLen; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

// [version, ecPerBlock, g1Count, g1Data, g2Count, g2Data, alignCenters, remainderBits]
const VERSION_SPECS = [
  null,
  [1, 7, 1, 19, 0, 0, [], 0],
  [2, 10, 1, 34, 0, 0, [6, 18], 7],
  [3, 15, 1, 55, 0, 0, [6, 22], 7],
  [4, 20, 1, 80, 0, 0, [6, 26], 7],
  [5, 26, 1, 108, 0, 0, [6, 30], 7],
  [6, 18, 2, 68, 0, 0, [6, 34], 7],
  [7, 20, 2, 78, 0, 0, [6, 22, 38], 0],
  [8, 24, 2, 97, 0, 0, [6, 24, 42], 0],
  [9, 30, 2, 116, 0, 0, [6, 26, 46], 0],
  [10, 18, 2, 68, 2, 69, [6, 28, 50], 0],
  [11, 20, 4, 81, 0, 0, [6, 30, 54], 0],
  [12, 24, 2, 92, 2, 93, [6, 32, 58], 0],
];

function utf8Bytes(str) {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(str);
  }
  const encoded = unescape(encodeURIComponent(str));
  const out = new Uint8Array(encoded.length);
  for (let i = 0; i < encoded.length; i++) out[i] = encoded.charCodeAt(i);
  return out;
}

function chooseVersion(byteLen) {
  for (let v = 1; v < VERSION_SPECS.length; v++) {
    const [, , g1c, g1d, g2c, g2d] = VERSION_SPECS[v];
    const capBytes = g1c * g1d + g2c * g2d;
    const headerBits = 4 + (v <= 9 ? 8 : 16);
    if (Math.ceil((headerBits + byteLen * 8) / 8) <= capBytes) return v;
  }
  throw new Error("二维码内容过长");
}

function buildCodewords(bytes, version) {
  const [, ecLen, g1c, g1d, g2c, g2d] = VERSION_SPECS[version];
  const totalData = g1c * g1d + g2c * g2d;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
  const maxBits = totalData * 8;
  for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const data = new Uint8Array(totalData);
  for (let i = 0; i < bits.length / 8; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    data[i] = b;
  }
  const pads = [0xec, 0x11];
  for (let i = bits.length / 8, p = 0; i < totalData; i++, p++) data[i] = pads[p & 1];

  const blocks = [];
  let offset = 0;
  for (let i = 0; i < g1c; i++) {
    const d = data.slice(offset, offset + g1d);
    offset += g1d;
    blocks.push({ data: d, ec: rsCompute(d, ecLen) });
  }
  for (let i = 0; i < g2c; i++) {
    const d = data.slice(offset, offset + g2d);
    offset += g2d;
    blocks.push({ data: d, ec: rsCompute(d, ecLen) });
  }

  const out = [];
  const maxD = Math.max(g1d, g2d);
  for (let i = 0; i < maxD; i++) {
    for (const blk of blocks) {
      if (i < blk.data.length) out.push(blk.data[i]);
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (const blk of blocks) out.push(blk.ec[i]);
  }
  return out;
}

function bchFormatInfo(mask) {
  const data = (0b01 << 3) | mask; // ECC Level L = 01
  let d = data << 10;
  while ((d >>> 10) !== 0) {
    const shift = 31 - Math.clz32(d) - 10;
    d ^= 0x537 << shift;
  }
  return ((data << 10) | d) ^ 0x5412;
}

function bchVersionInfo(version) {
  let d = version << 12;
  while ((d >>> 12) !== 0) {
    const shift = 31 - Math.clz32(d) - 12;
    d ^= 0x1f25 << shift;
  }
  return (version << 12) | d;
}

function makeBaseMatrix(version) {
  const size = 17 + version * 4;
  const mod = Array.from({ length: size }, () => new Uint8Array(size));
  const reserved = Array.from({ length: size }, () => new Uint8Array(size));

  const set = (r, c, v, res = true) => {
    mod[r][c] = v ? 1 : 0;
    if (res) reserved[r][c] = 1;
  };

  const placeFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        set(r, c, inOuter && (onBorder || inCenter), true);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    set(6, i, i % 2 === 0, true);
    set(i, 6, i % 2 === 0, true);
  }

  // Alignment patterns (skip only the 3 corners occupied by finder patterns)
  const centers = VERSION_SPECS[version][6];
  const last = centers.length - 1;
  for (let i = 0; i < centers.length; i++) {
    for (let j = 0; j < centers.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
      const r0 = centers[i];
      const c0 = centers[j];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          set(r0 + dr, c0 + dc, dark, true);
        }
      }
    }
  }

  // Reserve format info slots
  for (let i = 0; i <= 8; i++) {
    if (!reserved[8][i]) set(8, i, false, true);
    if (!reserved[i][8]) set(i, 8, false, true);
  }
  for (let i = 0; i < 8; i++) {
    set(8, size - 1 - i, false, true);
    if (i < 7) set(size - 1 - i, 8, false, true);
  }

  // Dark module (always dark at row 4*V+9 == size-8, col 8)
  set(size - 8, 8, true, true);

  // Version info for v >= 7
  if (version >= 7) {
    const vinfo = bchVersionInfo(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vinfo >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(b, a, bit, true);
      set(a, b, bit, true);
    }
  }

  return { size, mod, reserved };
}

function maskCond(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
    case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
    case 7: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
    default: return false;
  }
}

function applyFormat(mod, size, mask) {
  const f = bchFormatInfo(mask);
  for (let i = 0; i < 15; i++) {
    const bit = ((f >>> i) & 1) === 1 ? 1 : 0;
    if (i < 6) mod[i][8] = bit;
    else if (i < 8) mod[i + 1][8] = bit;
    else mod[size - 15 + i][8] = bit;

    if (i < 8) mod[8][size - 1 - i] = bit;
    else if (i < 9) mod[8][7] = bit;
    else mod[8][14 - i] = bit;
  }
}

function penaltyScore(mod, size) {
  let score = 0;
  // Rule 1: consecutive runs
  for (let r = 0; r < size; r++) {
    let run = 1;
    for (let c = 1; c < size; c++) {
      if (mod[r][c] === mod[r][c - 1]) {
        run++;
      } else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  for (let c = 0; c < size; c++) {
    let run = 1;
    for (let r = 1; r < size; r++) {
      if (mod[r][c] === mod[r - 1][c]) {
        run++;
      } else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = mod[r][c];
      if (v === mod[r][c + 1] && v === mod[r + 1][c] && v === mod[r + 1][c + 1]) score += 3;
    }
  }
  // Rule 4: dark ratio
  let dark = 0;
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) dark += mod[r][c];
  const pct = (dark * 100) / (size * size);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text) {
  const bytes = utf8Bytes(String(text || ""));
  const version = chooseVersion(bytes.length);
  const codewords = buildCodewords(bytes, version);
  const totalBits = codewords.length * 8 + VERSION_SPECS[version][7];
  const { size, mod: base, reserved } = makeBaseMatrix(version);

  let bitIdx = 0;
  let upward = true;
  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (reserved[r][c]) continue;
        let bit = 0;
        if (bitIdx < codewords.length * 8) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
        }
        if (bitIdx < totalBits) bitIdx++;
        base[r][c] = bit;
      }
    }
    upward = !upward;
  }

  let bestMod = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.map(row => new Uint8Array(row));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!reserved[r][c] && maskCond(mask, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    applyFormat(candidate, size, mask);
    const sc = penaltyScore(candidate, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMod = candidate;
    }
  }
  return { size, modules: bestMod };
}

export function renderQrSvg(text, pixelSize = 180) {
  const { size, modules } = encodeQrMatrix(text);
  const quiet = 4;
  const full = size + quiet * 2;
  const rects = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) {
        rects.push(`<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${pixelSize}" height="${pixelSize}" viewBox="0 0 ${full} ${full}" shape-rendering="crispEdges" role="img" aria-label="HTTPS 隧道扫码连接"><rect width="${full}" height="${full}" fill="#ffffff" rx="2"/><g fill="#0b1220">${rects.join("")}</g></svg>`;
}
