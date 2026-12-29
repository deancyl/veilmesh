// Clean-room ISO/IEC 18004 QR Code (Byte mode, ECC Level L, Versions 1..20)
// SVG generator + VM1 short invite code codec (UTF-8 JSON + Base64URL + CRC-16/CCITT).
// Pure ES module, zero external dependencies.

export const SHORT_CODE_PREFIX = "VM1-";
export const JOIN_URI_PREFIX = "veilmesh://join?";

const SHORT_KEY_TO_URI = Object.freeze({
  n: "net",
  k: "rk",
  r: "rdv",
  s: "sid",
  e: "exp",
  m: "name",
  p: "spk",
  i: "sni",
  z: "nk",
  g: "sig",
});

const URI_KEY_TO_SHORT = Object.freeze(
  Object.fromEntries(Object.entries(SHORT_KEY_TO_URI).map(([s, u]) => [u, s]))
);

const REQUIRED_JOIN_PARAMS = Object.freeze(["net", "rk", "rdv", "sid", "exp", "sig"]);
const ALLOWED_JOIN_PARAMS = new Set([...REQUIRED_JOIN_PARAMS, "name", "spk", "sni", "nk"]);

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

// ---------------------------------------------------------------------------
// CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, xorout 0x0000)
// ---------------------------------------------------------------------------

export function crc16Ccitt(bytes) {
  let crc = 0xffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc ^= (bytes[i] & 0xff) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc & 0xffff;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  let base64;
  if (typeof btoa === "function") {
    base64 = btoa(binary);
  } else {
    base64 = Buffer.from(bytes).toString("base64");
  }
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("短邀请码 Base64URL 字符无效");
  }
  const padLen = (4 - (str.length % 4)) % 4;
  if (padLen === 3) {
    throw new Error("短邀请码 Base64URL 长度非法");
  }
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  if (typeof atob === "function") {
    const binary = atob(base64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(base64, "base64"));
}

/**
 * Encode a `veilmesh://join?...` URI into a reversible short code:
 * `VM1-<base64url>-<4-hex-crc16>`.
 */
export function encodeShortInviteCode(joinUri) {
  if (typeof joinUri !== "string") {
    throw new Error("邀请链接必须是字符串");
  }
  const trimmed = joinUri.trim();
  if (!trimmed.startsWith(JOIN_URI_PREFIX)) {
    throw new Error("仅支持将 veilmesh://join?... 邀请链接编码为短码");
  }
  const query = trimmed.slice(JOIN_URI_PREFIX.length);
  if (!query) {
    throw new Error("邀请链接缺少查询参数");
  }

  const compact = {};
  for (const part of query.split("&")) {
    if (!part) throw new Error("邀请链接包含空参数");
    const eq = part.indexOf("=");
    if (eq === -1) throw new Error(`邀请链接参数缺少 '=': ${part}`);
    const key = part.slice(0, eq);
    const rawVal = part.slice(eq + 1);
    if (!ALLOWED_JOIN_PARAMS.has(key)) {
      throw new Error(`邀请链接包含未知参数: ${key}`);
    }
    const shortKey = URI_KEY_TO_SHORT[key];
    if (Object.prototype.hasOwnProperty.call(compact, shortKey)) {
      throw new Error(`邀请链接包含重复参数: ${key}`);
    }
    compact[shortKey] = rawVal;
  }

  for (const req of REQUIRED_JOIN_PARAMS) {
    const shortKey = URI_KEY_TO_SHORT[req];
    if (!Object.prototype.hasOwnProperty.call(compact, shortKey) || !compact[shortKey]) {
      throw new Error(`邀请链接缺少必需参数: ${req}`);
    }
  }

  const payloadBytes = TEXT_ENCODER.encode(JSON.stringify(compact));
  const payloadB64 = bytesToBase64Url(payloadBytes);
  const crcHex = crc16Ccitt(payloadBytes).toString(16).padStart(4, "0");
  return `${SHORT_CODE_PREFIX}${payloadB64}-${crcHex}`;
}

/**
 * Decode a `VM1-<base64url>-<4-hex-crc16>` short code back into the exact
 * `veilmesh://join?...` URI string. Rejects malformed or tampered codes with
 * plain-Chinese Error messages.
 */
export function decodeShortInviteCode(code) {
  if (typeof code !== "string") {
    throw new Error("短邀请码必须是字符串");
  }
  const trimmed = code.trim();
  if (!trimmed.startsWith(SHORT_CODE_PREFIX)) {
    throw new Error("短邀请码必须以 VM1- 开头");
  }
  const body = trimmed.slice(SHORT_CODE_PREFIX.length);
  const dashIdx = body.lastIndexOf("-");
  if (dashIdx <= 0 || dashIdx !== body.length - 5) {
    throw new Error("短邀请码格式错误（应为 VM1-<内容>-<4位校验码>）");
  }
  const payloadB64 = body.slice(0, dashIdx);
  const crcHex = body.slice(dashIdx + 1).toLowerCase();
  if (!/^[0-9a-f]{4}$/.test(crcHex)) {
    throw new Error("短邀请码校验位格式无效（应为 4 位十六进制）");
  }

  const payloadBytes = base64UrlToBytes(payloadB64);
  const actualCrc = crc16Ccitt(payloadBytes).toString(16).padStart(4, "0");
  if (actualCrc !== crcHex) {
    throw new Error(`短邀请码校验失败：内容可能被截断或篡改（期望 ${crcHex}，实际 ${actualCrc}）`);
  }

  let parsed;
  try {
    parsed = JSON.parse(TEXT_DECODER.decode(payloadBytes));
  } catch {
    throw new Error("短邀请码内容无法解析为有效 JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("短邀请码内部结构无效");
  }

  const pairs = [];
  const seen = new Set();
  for (const [shortKey, rawVal] of Object.entries(parsed)) {
    const uriKey = SHORT_KEY_TO_URI[shortKey];
    if (!uriKey) {
      throw new Error(`短邀请码包含未知字段: ${shortKey}`);
    }
    if (typeof rawVal !== "string") {
      throw new Error(`短邀请码字段值必须是字符串: ${uriKey}`);
    }
    if (seen.has(uriKey)) {
      throw new Error(`短邀请码包含重复字段: ${uriKey}`);
    }
    seen.add(uriKey);
    pairs.push(`${uriKey}=${rawVal}`);
  }

  for (const req of REQUIRED_JOIN_PARAMS) {
    if (!seen.has(req)) {
      throw new Error(`短邀请码缺少必需参数: ${req}`);
    }
  }

  return `${JOIN_URI_PREFIX}${pairs.join("&")}`;
}

// ---------------------------------------------------------------------------
// ISO/IEC 18004 QR Code Generator (Byte mode, ECC Level L, Versions 1..20)
// ---------------------------------------------------------------------------

// [version]: [ecCodewordsPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
const QR_EC_TABLE_L = [
  null,
  [7, 1, 19, 0, 0],     // V1  (21x21)
  [10, 1, 34, 0, 0],    // V2  (25x25)
  [15, 1, 55, 0, 0],    // V3  (29x29)
  [20, 1, 80, 0, 0],    // V4  (33x33)
  [26, 1, 108, 0, 0],   // V5  (37x37)
  [18, 2, 68, 0, 0],    // V6  (41x41)
  [20, 2, 78, 0, 0],    // V7  (45x45)
  [24, 2, 97, 0, 0],    // V8  (49x49)
  [30, 2, 116, 0, 0],   // V9  (53x53)
  [18, 2, 68, 2, 69],   // V10 (57x57)
  [20, 4, 81, 0, 0],    // V11 (61x61)
  [24, 2, 92, 2, 93],   // V12 (65x65)
  [26, 4, 107, 0, 0],   // V13 (69x69)
  [30, 3, 115, 1, 116], // V14 (73x73)
  [22, 5, 87, 1, 88],   // V15 (77x77)
  [24, 5, 98, 1, 99],   // V16 (81x81)
  [28, 1, 107, 5, 108], // V17 (85x85)
  [30, 5, 120, 1, 121], // V18 (89x89)
  [28, 3, 113, 4, 114], // V19 (93x93)
  [28, 3, 107, 5, 108], // V20 (97x97)
];

// Alignment pattern center coordinates for versions 1..20 (ISO/IEC 18004 Annex E)
const ALIGNMENT_PATTERNS = [
  null,
  [],                    // V1
  [6, 18],               // V2
  [6, 22],               // V3
  [6, 26],               // V4
  [6, 30],               // V5
  [6, 34],               // V6
  [6, 22, 38],           // V7
  [6, 24, 42],           // V8
  [6, 26, 46],           // V9
  [6, 28, 50],           // V10
  [6, 30, 54],           // V11
  [6, 32, 58],           // V12
  [6, 34, 62],           // V13
  [6, 26, 46, 66],       // V14
  [6, 26, 48, 70],       // V15
  [6, 26, 50, 74],       // V16
  [6, 30, 54, 78],       // V17
  [6, 30, 56, 82],       // V18
  [6, 30, 58, 86],       // V19
  [6, 34, 62, 90],       // V20
];

// GF(256) exp/log tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j += 1) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function selectQrVersion(byteLen) {
  for (let v = 1; v <= 20; v += 1) {
    const [, g1Blocks, g1Data, g2Blocks, g2Data] = QR_EC_TABLE_L[v];
    const totalDataCw = g1Blocks * g1Data + g2Blocks * g2Data;
    const countBits = v <= 9 ? 8 : 16;
    const capacityBits = totalDataCw * 8;
    const neededBits = 4 + countBits + byteLen * 8;
    if (neededBits <= capacityBits) {
      return v;
    }
  }
  throw new Error(`二维码内容过长（${byteLen} 字节），超出版本 1..20 (ECC L) 容量上限`);
}

function buildDataCodewords(bytes, version) {
  const [, g1Blocks, g1Data, g2Blocks, g2Data] = QR_EC_TABLE_L[version];
  const totalDataCw = g1Blocks * g1Data + g2Blocks * g2Data;
  const maxBits = totalDataCw * 8;
  const bits = [];

  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Mode indicator: Byte mode (0100)
  pushBits(0b0100, 4);
  // Character count indicator
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  // Payload bytes
  for (let i = 0; i < bytes.length; i += 1) {
    pushBits(bytes[i], 8);
  }
  // Terminator (up to 4 zero bits)
  const terminator = Math.min(4, maxBits - bits.length);
  for (let i = 0; i < terminator; i += 1) bits.push(0);
  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = new Uint8Array(totalDataCw);
  for (let i = 0; i < bits.length / 8; i += 1) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) {
      b = (b << 1) | bits[i * 8 + j];
    }
    codewords[i] = b;
  }

  // Pad bytes alternating 0xEC and 0x11
  const padBytes = [0xec, 0x11];
  for (let i = bits.length / 8, p = 0; i < totalDataCw; i += 1, p = (p + 1) & 1) {
    codewords[i] = padBytes[p];
  }
  return codewords;
}

function interleaveBlocks(dataCodewords, version) {
  const [ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = QR_EC_TABLE_L[version];
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;

  for (let i = 0; i < g1Blocks; i += 1) {
    const block = dataCodewords.slice(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeEcc(block, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i += 1) {
    const block = dataCodewords.slice(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeEcc(block, ecPerBlock));
  }

  const maxDataLen = Math.max(g1Data, g2Data);
  const out = [];
  for (let col = 0; col < maxDataLen; col += 1) {
    for (let b = 0; b < dataBlocks.length; b += 1) {
      if (col < dataBlocks[b].length) out.push(dataBlocks[b][col]);
    }
  }
  for (let col = 0; col < ecPerBlock; col += 1) {
    for (let b = 0; b < ecBlocks.length; b += 1) {
      out.push(ecBlocks[b][col]);
    }
  }
  return new Uint8Array(out);
}

function computeFormatBits(eccLevelBits, maskPattern) {
  const data = ((eccLevelBits & 0x3) << 3) | (maskPattern & 0x7);
  let rem = data << 10;
  for (let i = 4; i >= 0; i -= 1) {
    if ((rem & (1 << (i + 10))) !== 0) {
      rem ^= 0x537 << i;
    }
  }
  return (((data << 10) | rem) ^ 0x5412) & 0x7fff;
}

function computeVersionBits(version) {
  let rem = version << 12;
  for (let i = 5; i >= 0; i -= 1) {
    if ((rem & (1 << (i + 12))) !== 0) {
      rem ^= 0x1f25 << i;
    }
  }
  return ((version << 12) | rem) & 0x3ffff;
}

function createEmptyGrid(size) {
  return Array.from({ length: size }, () => new Uint8Array(size));
}

function setFunctionModule(modules, isFunc, r, c, dark) {
  const size = modules.length;
  if (r < 0 || c < 0 || r >= size || c >= size) return;
  modules[r][c] = dark ? 1 : 0;
  isFunc[r][c] = 1;
}

function drawFinderPattern(modules, isFunc, topRow, leftCol) {
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = topRow + dr;
      const c = leftCol + dc;
      if (r < 0 || c < 0 || r >= modules.length || c >= modules.length) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const inInner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      setFunctionModule(modules, isFunc, r, c, inOuter && (onBorder || inInner));
    }
  }
}

function drawAlignmentPattern(modules, isFunc, centerRow, centerCol) {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
      setFunctionModule(modules, isFunc, centerRow + dr, centerCol + dc, dark);
    }
  }
}

function drawFunctionPatterns(version) {
  const size = 17 + 4 * version;
  const modules = createEmptyGrid(size);
  const isFunc = createEmptyGrid(size);

  // Finder patterns + separators
  drawFinderPattern(modules, isFunc, 0, 0);
  drawFinderPattern(modules, isFunc, 0, size - 7);
  drawFinderPattern(modules, isFunc, size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    const dark = (i & 1) === 0;
    setFunctionModule(modules, isFunc, 6, i, dark);
    setFunctionModule(modules, isFunc, i, 6, dark);
  }

  // Alignment patterns (skip corners overlapping finder patterns)
  const coords = ALIGNMENT_PATTERNS[version];
  if (coords.length > 0) {
    const maxIdx = coords.length - 1;
    for (let i = 0; i <= maxIdx; i += 1) {
      for (let j = 0; j <= maxIdx; j += 1) {
        if ((i === 0 && j === 0) || (i === 0 && j === maxIdx) || (i === maxIdx && j === 0)) {
          continue;
        }
        drawAlignmentPattern(modules, isFunc, coords[i], coords[j]);
      }
    }
  }

  // Dark module
  setFunctionModule(modules, isFunc, 4 * version + 9, 8, true);

  // Reserve format info areas
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      isFunc[8][i] = 1;
      isFunc[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    isFunc[8][size - 1 - i] = 1;
  }
  for (let i = 0; i < 7; i += 1) {
    isFunc[size - 1 - i][8] = 1;
  }

  // Version info blocks (versions >= 7)
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i += 1) {
      const dark = ((vBits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunctionModule(modules, isFunc, b, a, dark);
      setFunctionModule(modules, isFunc, a, b, dark);
    }
  }

  return { modules, isFunc };
}

function drawFormatBits(modules, maskPattern) {
  const size = modules.length;
  // ECC Level L indicator bits = 0b01
  const fmt = computeFormatBits(0b01, maskPattern);

  // Around top-left finder
  const tlCoords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i += 1) {
    const dark = ((fmt >>> i) & 1) !== 0;
    const [r, c] = tlCoords[i];
    modules[r][c] = dark ? 1 : 0;
  }

  // Top-right (bits 0..7) and bottom-left (bits 8..14)
  for (let i = 0; i < 8; i += 1) {
    modules[8][size - 1 - i] = ((fmt >>> i) & 1) !== 0 ? 1 : 0;
  }
  for (let i = 0; i < 7; i += 1) {
    modules[size - 7 + i][8] = ((fmt >>> (i + 8)) & 1) !== 0 ? 1 : 0;
  }
}

function placeDataBits(modules, isFunc, codewords) {
  const size = modules.length;
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  let upward = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = rightCol - dx;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          const byte = codewords[bitIdx >>> 3];
          bit = (byte >>> (7 - (bitIdx & 7))) & 1;
          bitIdx += 1;
        }
        modules[r][c] = bit;
      }
    }
    upward = !upward;
  }
}

function maskCondition(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function cloneGrid(grid) {
  return grid.map((row) => new Uint8Array(row));
}

function applyMask(modules, isFunc, mask) {
  const size = modules.length;
  const out = cloneGrid(modules);
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (!isFunc[r][c] && maskCondition(mask, r, c)) {
        out[r][c] ^= 1;
      }
    }
  }
  return out;
}

function computePenalty(grid) {
  const size = grid.length;
  let penalty = 0;

  // Rule 1: runs of 5+ same-color modules in rows and columns
  for (let r = 0; r < size; r += 1) {
    let runColor = grid[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      if (grid[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = grid[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c += 1) {
    let runColor = grid[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      if (grid[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = grid[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 same-color blocks
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side
  const matchFinderLike = (line) => {
    let hits = 0;
    for (let i = 0; i <= line.length - 11; i += 1) {
      const p1 =
        line[i] === 1 &&
        line[i + 1] === 0 &&
        line[i + 2] === 1 &&
        line[i + 3] === 1 &&
        line[i + 4] === 1 &&
        line[i + 5] === 0 &&
        line[i + 6] === 1 &&
        line[i + 7] === 0 &&
        line[i + 8] === 0 &&
        line[i + 9] === 0 &&
        line[i + 10] === 0;
      const p2 =
        line[i] === 0 &&
        line[i + 1] === 0 &&
        line[i + 2] === 0 &&
        line[i + 3] === 0 &&
        line[i + 4] === 1 &&
        line[i + 5] === 0 &&
        line[i + 6] === 1 &&
        line[i + 7] === 1 &&
        line[i + 8] === 1 &&
        line[i + 9] === 0 &&
        line[i + 10] === 1;
      if (p1 || p2) hits += 1;
    }
    return hits * 40;
  };
  for (let r = 0; r < size; r += 1) {
    penalty += matchFinderLike(grid[r]);
  }
  const colBuf = new Uint8Array(size);
  for (let c = 0; c < size; c += 1) {
    for (let r = 0; r < size; r += 1) colBuf[r] = grid[r][c];
    penalty += matchFinderLike(colBuf);
  }

  // Rule 4: dark module ratio deviation from 50%
  let darkCount = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) darkCount += grid[r][c];
  }
  const pct = (darkCount * 100) / (size * size);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  penalty += k * 10;

  return penalty;
}

/**
 * Generate an ISO/IEC 18004 Byte-mode QR code matrix (ECC Level L, Versions 1..20).
 * Returns `{ size, version, eccLevel: "L", mask, modules }` where `modules` is `boolean[][]`.
 */
export function generateQrMatrix(text) {
  if (typeof text !== "string") {
    throw new Error("二维码内容必须是字符串");
  }
  const bytes = TEXT_ENCODER.encode(text);
  const version = selectQrVersion(bytes.length);
  const size = 17 + 4 * version;

  const dataCw = buildDataCodewords(bytes, version);
  const interleaved = interleaveBlocks(dataCw, version);
  const { modules: base, isFunc } = drawFunctionPatterns(version);
  placeDataBits(base, isFunc, interleaved);

  let bestMask = 0;
  let bestPenalty = Infinity;
  let bestGrid = null;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = applyMask(base, isFunc, mask);
    drawFormatBits(candidate, mask);
    const penalty = computePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestGrid = candidate;
    }
  }

  const modules = bestGrid.map((row) => Array.from(row, (v) => v === 1));
  return { size, version, eccLevel: "L", mask: bestMask, modules };
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Render a QR code as a crisp inline `<svg ...>` string.
 */
export function renderQrSvg(text, opts = {}) {
  const quietZone = Number.isInteger(opts.quietZone) && opts.quietZone >= 0 ? opts.quietZone : 4;
  const moduleSize = typeof opts.moduleSize === "number" && opts.moduleSize > 0 ? opts.moduleSize : 4;
  const darkColor = typeof opts.darkColor === "string" && opts.darkColor ? opts.darkColor : "#0f172a";
  const lightColor = typeof opts.lightColor === "string" && opts.lightColor ? opts.lightColor : "#ffffff";
  const title = typeof opts.title === "string" && opts.title.trim() ? opts.title.trim() : null;

  const { size, version, modules } = generateQrMatrix(text);
  const totalModules = size + quietZone * 2;
  const pxSize = totalModules * moduleSize;

  const paths = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c]) {
        const x = c + quietZone;
        const y = r + quietZone;
        paths.push(`M${x},${y}h1v1h-1z`);
      }
    }
  }

  const titleEl = title ? `<title>${escapeXml(title)}</title>` : "";
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalModules} ${totalModules}" ` +
    `width="${pxSize}" height="${pxSize}" shape-rendering="crispEdges" role="img" ` +
    `data-qr-version="${version}" data-qr-size="${size}" data-qr-quiet-zone="${quietZone}">` +
    titleEl +
    `<rect width="100%" height="100%" fill="${escapeXml(lightColor)}"/>` +
    `<path d="${paths.join("")}" fill="${escapeXml(darkColor)}"/>` +
    `</svg>`
  );
}
