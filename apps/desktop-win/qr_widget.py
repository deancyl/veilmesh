# -*- coding: utf-8 -*-
"""Clean-room pure-Python ISO/IEC 18004 QR Code generator & Qt widget.

Byte mode, ECC Level L, Versions 1..20, GF(256) Reed-Solomon.
Zero third-party dependencies beyond PySide6.
Direct clean-room port of apps/panel-web/qrcode.mjs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QImage, QPainter, QPixmap
from PySide6.QtWidgets import QLabel, QWidget

# [ecCodewordsPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
_QR_EC_TABLE_L: List[Optional[Tuple[int, int, int, int, int]]] = [
    None,
    (7, 1, 19, 0, 0),      # V1  (21x21)
    (10, 1, 34, 0, 0),     # V2  (25x25)
    (15, 1, 55, 0, 0),     # V3  (29x29)
    (20, 1, 80, 0, 0),     # V4  (33x33)
    (26, 1, 108, 0, 0),    # V5  (37x37)
    (18, 2, 68, 0, 0),     # V6  (41x41)
    (20, 2, 78, 0, 0),     # V7  (45x45)
    (24, 2, 97, 0, 0),     # V8  (49x49)
    (30, 2, 116, 0, 0),    # V9  (53x53)
    (18, 2, 68, 2, 69),    # V10 (57x57)
    (20, 4, 81, 0, 0),     # V11 (61x61)
    (24, 2, 92, 2, 93),    # V12 (65x65)
    (26, 4, 107, 0, 0),    # V13 (69x69)
    (30, 3, 115, 1, 116),  # V14 (73x73)
    (22, 5, 87, 1, 88),    # V15 (77x77)
    (24, 5, 98, 1, 99),    # V16 (81x81)
    (28, 1, 107, 5, 108),  # V17 (85x85)
    (30, 5, 120, 1, 121),  # V18 (89x89)
    (28, 3, 113, 4, 114),  # V19 (93x93)
    (28, 3, 107, 5, 108),  # V20 (97x97)
]

_ALIGNMENT_PATTERNS: List[Optional[Tuple[int, ...]]] = [
    None,
    (),
    (6, 18),
    (6, 22),
    (6, 26),
    (6, 30),
    (6, 34),
    (6, 22, 38),
    (6, 24, 42),
    (6, 26, 46),
    (6, 28, 50),
    (6, 30, 54),
    (6, 32, 58),
    (6, 34, 62),
    (6, 26, 46, 66),
    (6, 26, 48, 70),
    (6, 26, 50, 74),
    (6, 30, 54, 78),
    (6, 30, 56, 82),
    (6, 30, 58, 86),
    (6, 34, 62, 90),
]

# GF(256) exp/log tables with primitive polynomial 0x11d
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> List[int]:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, factor)
        poly = nxt
    return poly


def _rs_compute_ecc(data: bytes, ec_count: int) -> List[int]:
    gen = _rs_generator_poly(ec_count)
    rem = [0] * ec_count
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for j in range(ec_count):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


def _select_qr_version(byte_len: int) -> int:
    for v in range(1, 21):
        entry = _QR_EC_TABLE_L[v]
        assert entry is not None
        _, g1_blocks, g1_data, g2_blocks, g2_data = entry
        total_data_cw = g1_blocks * g1_data + g2_blocks * g2_data
        count_bits = 8 if v <= 9 else 16
        capacity_bits = total_data_cw * 8
        needed_bits = 4 + count_bits + byte_len * 8
        if needed_bits <= capacity_bits:
            return v
    raise ValueError(f"二维码内容过长（{byte_len} 字节），超出版本 1..20 (ECC L) 容量上限")


def _build_data_codewords(data: bytes, version: int) -> bytes:
    entry = _QR_EC_TABLE_L[version]
    assert entry is not None
    _, g1_blocks, g1_data, g2_blocks, g2_data = entry
    total_data_cw = g1_blocks * g1_data + g2_blocks * g2_data
    max_bits = total_data_cw * 8
    bits: List[int] = []

    def push_bits(val: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            bits.append((val >> i) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(len(data), 8 if version <= 9 else 16)
    for b in data:
        push_bits(b, 8)

    terminator = min(4, max_bits - len(bits))
    bits.extend([0] * terminator)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = bytearray(total_data_cw)
    num_data_bytes = len(bits) // 8
    for i in range(num_data_bytes):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i * 8 + j]
        codewords[i] = val

    pad_bytes = (0xEC, 0x11)
    for p, i in enumerate(range(num_data_bytes, total_data_cw)):
        codewords[i] = pad_bytes[p & 1]
    return bytes(codewords)


def _interleave_blocks(data_cw: bytes, version: int) -> bytes:
    entry = _QR_EC_TABLE_L[version]
    assert entry is not None
    ec_per_block, g1_blocks, g1_data, g2_blocks, g2_data = entry
    data_blocks: List[bytes] = []
    ec_blocks: List[List[int]] = []
    offset = 0

    for _ in range(g1_blocks):
        block = data_cw[offset : offset + g1_data]
        offset += g1_data
        data_blocks.append(block)
        ec_blocks.append(_rs_compute_ecc(block, ec_per_block))
    for _ in range(g2_blocks):
        block = data_cw[offset : offset + g2_data]
        offset += g2_data
        data_blocks.append(block)
        ec_blocks.append(_rs_compute_ecc(block, ec_per_block))

    max_data_len = max(g1_data, g2_data)
    out = bytearray()
    for col in range(max_data_len):
        for block in data_blocks:
            if col < len(block):
                out.append(block[col])
    for col in range(ec_per_block):
        for ec in ec_blocks:
            out.append(ec[col])
    return bytes(out)


def _compute_format_bits(ecc_level_bits: int, mask_pattern: int) -> int:
    data = ((ecc_level_bits & 0x3) << 3) | (mask_pattern & 0x7)
    rem = data << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    return (((data << 10) | rem) ^ 0x5412) & 0x7FFF


def _compute_version_bits(version: int) -> int:
    rem = version << 12
    for i in range(5, -1, -1):
        if rem & (1 << (i + 12)):
            rem ^= 0x1F25 << i
    return ((version << 12) | rem) & 0x3FFFF


def _draw_function_patterns(version: int) -> Tuple[List[List[int]], List[List[int]]]:
    size = 17 + 4 * version
    modules = [[0] * size for _ in range(size)]
    is_func = [[0] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = 1 if dark else 0
            is_func[r][c] = 1

    def draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_inner = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, in_outer and (on_border or in_inner))

    def draw_alignment(cr: int, cc: int) -> None:
        for dr in range(-2, 3):
            for dc in range(-2, 3):
                set_func(cr + dr, cc + dc, max(abs(dr), abs(dc)) != 1)

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    for i in range(8, size - 8):
        dark = (i & 1) == 0
        set_func(6, i, dark)
        set_func(i, 6, dark)

    coords = _ALIGNMENT_PATTERNS[version] or ()
    if coords:
        max_idx = len(coords) - 1
        for i in range(max_idx + 1):
            for j in range(max_idx + 1):
                if (i == 0 and j == 0) or (i == 0 and j == max_idx) or (i == max_idx and j == 0):
                    continue
                draw_alignment(coords[i], coords[j])

    set_func(4 * version + 9, 8, True)

    for i in range(9):
        if i != 6:
            is_func[8][i] = 1
            is_func[i][8] = 1
    for i in range(8):
        is_func[8][size - 1 - i] = 1
    for i in range(7):
        is_func[size - 1 - i][8] = 1

    if version >= 7:
        v_bits = _compute_version_bits(version)
        for i in range(18):
            dark = ((v_bits >> i) & 1) != 0
            a = size - 11 + (i % 3)
            b = i // 3
            set_func(b, a, dark)
            set_func(a, b, dark)

    return modules, is_func


def _draw_format_bits(modules: List[List[int]], mask_pattern: int) -> None:
    size = len(modules)
    fmt = _compute_format_bits(0b01, mask_pattern)  # ECC Level L = 0b01
    tl_coords = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    for i, (r, c) in enumerate(tl_coords):
        modules[r][c] = 1 if ((fmt >> i) & 1) else 0
    for i in range(8):
        modules[8][size - 1 - i] = 1 if ((fmt >> i) & 1) else 0
    for i in range(7):
        modules[size - 7 + i][8] = 1 if ((fmt >> (i + 8)) & 1) else 0


def _place_data_bits(modules: List[List[int]], is_func: List[List[int]], codewords: bytes) -> None:
    size = len(modules)
    total_bits = len(codewords) * 8
    bit_idx = 0
    upward = True
    right_col = size - 1
    while right_col >= 1:
        if right_col == 6:
            right_col = 5
        for step in range(size):
            r = (size - 1 - step) if upward else step
            for dx in range(2):
                c = right_col - dx
                if is_func[r][c]:
                    continue
                bit = 0
                if bit_idx < total_bits:
                    byte = codewords[bit_idx >> 3]
                    bit = (byte >> (7 - (bit_idx & 7))) & 1
                    bit_idx += 1
                modules[r][c] = bit
        upward = not upward
        right_col -= 2


def _mask_condition(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    if mask == 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    return False


def _compute_penalty(grid: List[List[int]]) -> int:
    size = len(grid)
    penalty = 0

    # Rule 1
    for r in range(size):
        row = grid[r]
        run_color = row[0]
        run_len = 1
        for c in range(1, size):
            if row[c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    penalty += 3 + (run_len - 5)
                run_color = row[c]
                run_len = 1
        if run_len >= 5:
            penalty += 3 + (run_len - 5)

    for c in range(size):
        run_color = grid[0][c]
        run_len = 1
        for r in range(1, size):
            if grid[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    penalty += 3 + (run_len - 5)
                run_color = grid[r][c]
                run_len = 1
        if run_len >= 5:
            penalty += 3 + (run_len - 5)

    # Rule 2
    for r in range(size - 1):
        row0 = grid[r]
        row1 = grid[r + 1]
        for c in range(size - 1):
            v = row0[c]
            if v == row0[c + 1] and v == row1[c] and v == row1[c + 1]:
                penalty += 3

    # Rule 3
    p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1]

    def match_line(line: List[int]) -> int:
        hits = 0
        for i in range(len(line) - 10):
            seg = line[i : i + 11]
            if seg == p1 or seg == p2:
                hits += 1
        return hits * 40

    for r in range(size):
        penalty += match_line(grid[r])
    for c in range(size):
        penalty += match_line([grid[r][c] for r in range(size)])

    # Rule 4
    dark = sum(sum(row) for row in grid)
    pct = (dark * 100.0) / (size * size)
    k = int(abs(pct - 50.0) // 5)
    penalty += k * 10
    return penalty


def generate_qr_matrix(text: str) -> Dict[str, Any]:
    """Generate an ISO/IEC 18004 Byte-mode QR code matrix (ECC Level L, Versions 1..20)."""
    if not isinstance(text, str):
        raise ValueError("二维码内容必须是字符串")
    data = text.encode("utf-8")
    version = _select_qr_version(len(data))
    size = 17 + 4 * version

    data_cw = _build_data_codewords(data, version)
    interleaved = _interleave_blocks(data_cw, version)
    base, is_func = _draw_function_patterns(version)
    _place_data_bits(base, is_func, interleaved)

    best_mask = 0
    best_penalty = 1 << 60
    best_grid: Optional[List[List[int]]] = None
    for mask in range(8):
        cand = [
            [
                (base[r][c] ^ 1) if (not is_func[r][c] and _mask_condition(mask, r, c)) else base[r][c]
                for c in range(size)
            ]
            for r in range(size)
        ]
        _draw_format_bits(cand, mask)
        penalty = _compute_penalty(cand)
        if penalty < best_penalty:
            best_penalty = penalty
            best_mask = mask
            best_grid = cand

    assert best_grid is not None
    modules = [[v == 1 for v in row] for row in best_grid]
    return {
        "size": size,
        "version": version,
        "ecc_level": "L",
        "mask": best_mask,
        "modules": modules,
    }


def render_qr_pixmap(
    text: str,
    target_size: int = 168,
    quiet_zone: int = 3,
    dark_color: str = "#0f172a",
    light_color: str = "#ffffff",
) -> QPixmap:
    """Render QR code matrix directly into a crisp QPixmap."""
    matrix = generate_qr_matrix(text)
    size = matrix["size"]
    modules = matrix["modules"]
    total = size + quiet_zone * 2

    scale = max(1, target_size // total)
    img_px = total * scale

    img = QImage(img_px, img_px, QImage.Format.Format_RGB32)
    img.fill(QColor(light_color))
    painter = QPainter(img)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(dark_color))
    for r in range(size):
        row = modules[r]
        y = (r + quiet_zone) * scale
        for c in range(size):
            if row[c]:
                x = (c + quiet_zone) * scale
                painter.drawRect(x, y, scale, scale)
    painter.end()

    pm = QPixmap.fromImage(img)
    if img_px < target_size:
        pm = pm.scaled(
            target_size,
            target_size,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.FastTransformation,
        )
    return pm


class QrCodeWidget(QLabel):
    """QLabel-based widget that displays a pure-Python generated QR code."""

    def __init__(self, target_size: int = 148, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._target_size = int(target_size)
        self._last_text: str = ""
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedSize(self._target_size + 12, self._target_size + 12)
        self.setStyleSheet(
            "background-color: #ffffff; border: 1px solid #334155; border-radius: 6px; padding: 4px;"
        )
        self.clear_qr()

    def set_content(self, text: str) -> bool:
        if not text:
            self.clear_qr()
            return False
        if text == self._last_text and self.pixmap() is not None and not self.pixmap().isNull():
            return True
        try:
            pm = render_qr_pixmap(text, target_size=self._target_size)
        except ValueError:
            self.clear_qr("内容过长\n无法生成二维码")
            return False
        self._last_text = text
        self.setPixmap(pm)
        self.setText("")
        return True

    def clear_qr(self, placeholder: str = "QR 预览") -> None:
        self._last_text = ""
        self.setPixmap(QPixmap())
        self.setText(placeholder)
        self.setStyleSheet(
            "background-color: #0b1220; border: 1px dashed #475569; border-radius: 6px; "
            "color: #64748b; font-size: 11px; padding: 4px;"
        )

    def setPixmap(self, pixmap: QPixmap) -> None:  # type: ignore[override]
        super().setPixmap(pixmap)
        if pixmap is not None and not pixmap.isNull():
            self.setStyleSheet(
                "background-color: #ffffff; border: 1px solid #334155; border-radius: 6px; padding: 4px;"
            )
