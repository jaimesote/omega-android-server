"""Pure Python stdlib ISO/IEC 18004 QR Code (Byte mode, ECC-L, Versions 1-15) SVG generator.

Zero third-party packages and zero external CDNs — works 100% offline for WireGuard client configs.
"""

from __future__ import annotations

from typing import Sequence

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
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

# Version parameters for ECC Level L (ISO/IEC 18004 Table 9):
# version: (total_data_cw, ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)
_ECC_L_TABLE: dict[int, tuple[int, int, int, int, int, int]] = {
    1: (19, 7, 1, 19, 0, 0),
    2: (34, 10, 1, 34, 0, 0),
    3: (55, 15, 1, 55, 0, 0),
    4: (80, 20, 1, 80, 0, 0),
    5: (108, 26, 1, 108, 0, 0),
    6: (136, 18, 2, 68, 0, 0),
    7: (156, 20, 2, 78, 0, 0),
    8: (194, 24, 2, 97, 0, 0),
    9: (232, 30, 2, 116, 0, 0),
    10: (274, 18, 2, 68, 2, 69),
    11: (324, 20, 4, 81, 0, 0),
    12: (370, 24, 2, 92, 2, 93),
    13: (428, 26, 4, 107, 0, 0),
    14: (461, 30, 3, 115, 1, 116),
    15: (523, 22, 5, 87, 1, 88),
}

# Alignment pattern center coordinates (ISO/IEC 18004 Annex E)
_ALIGNMENT_COORDS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
    11: (6, 30, 54),
    12: (6, 32, 58),
    13: (6, 34, 62),
    14: (6, 26, 46, 66),
    15: (6, 26, 48, 70),
}

# 15-bit format strings for ECC Level L (bits 01) + masks 0..7 (pre-XORed with 0x5412)
_FORMAT_STRINGS_L: tuple[int, ...] = (
    0x77C4,
    0x72F3,
    0x7DAA,
    0x789D,
    0x662F,
    0x6318,
    0x6C41,
    0x6976,
)

# 18-bit version info strings for versions 7..15 (ISO/IEC 18004 Annex D)
_VERSION_STRINGS: dict[int, int] = {
    7: 0x07C94,
    8: 0x085BC,
    9: 0x09A99,
    10: 0x0A4D3,
    11: 0x0BBF6,
    12: 0x0C762,
    13: 0x0D847,
    14: 0x0E60D,
    15: 0x0F928,
}


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        factor = [1, _GF_EXP[i]]
        nxt = [0] * (len(poly) + 1)
        for j, a in enumerate(poly):
            for k, b in enumerate(factor):
                nxt[j + k] ^= _gf_mul(a, b)
        poly = nxt
    return poly


def _rs_remainder(data: Sequence[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    rem = [0] * ec_count
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for i in range(ec_count):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _select_version(byte_len: int) -> int:
    for ver in range(1, 16):
        total_data_cw = _ECC_L_TABLE[ver][0]
        count_bits = 8 if ver <= 9 else 16
        header_bits = 4 + count_bits
        capacity_bytes = (total_data_cw * 8 - header_bits) // 8
        if byte_len <= capacity_bytes:
            return ver
    raise ValueError(f"QR payload too large ({byte_len} bytes; max supported is 520 bytes).")


def _encode_data_codewords(payload: bytes, version: int) -> list[int]:
    total_data_cw = _ECC_L_TABLE[version][0]
    bits: list[int] = []

    def _append_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _append_bits(0b0100, 4)  # Byte mode
    _append_bits(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        _append_bits(b, 8)

    max_bits = total_data_cw * 8
    term_len = min(4, max_bits - len(bits))
    _append_bits(0, term_len)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        codewords.append(val)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[pad_idx & 1])
        pad_idx += 1
    return codewords


def _interleave_blocks(data_cw: list[int], version: int) -> list[int]:
    _, ec_len, g1_n, g1_len, g2_n, g2_len = _ECC_L_TABLE[version]
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, blk_len in ((g1_n, g1_len), (g2_n, g2_len)):
        for _ in range(count):
            blk = data_cw[offset : offset + blk_len]
            offset += blk_len
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_len))

    out: list[int] = []
    max_data = max(len(b) for b in data_blocks)
    for i in range(max_data):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for ec in ec_blocks:
            out.append(ec[i])
    return out


def _place_finder(grid: list[list[int | None]], reserved: list[list[bool]], r0: int, c0: int) -> None:
    size = len(grid)
    for dr in range(-1, 8):
        for dc in range(-1, 8):
            r, c = r0 + dr, c0 + dc
            if 0 <= r < size and 0 <= c < size:
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    grid[r][c] = 1 if dark else 0
                else:
                    grid[r][c] = 0
                reserved[r][c] = True


def _place_alignment(grid: list[list[int | None]], reserved: list[list[bool]], r0: int, c0: int) -> None:
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            dark = max(abs(dr), abs(dc)) != 1
            grid[r0 + dr][c0 + dc] = 1 if dark else 0
            reserved[r0 + dr][c0 + dc] = True


def _apply_format(grid: list[list[int | None]], mask_id: int) -> None:
    size = len(grid)
    fmt = _FORMAT_STRINGS_L[mask_id]
    bits = [(fmt >> i) & 1 for i in range(14, -1, -1)]
    # Top-left around finder
    coords_a = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    # Bottom-left + top-right
    coords_b = [
        (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
        (size - 5, 8), (size - 6, 8), (size - 7, 8),
        (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
        (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
    ]
    for bit, (r, c) in zip(bits, coords_a):
        grid[r][c] = bit
    for bit, (r, c) in zip(bits, coords_b):
        grid[r][c] = bit


def _apply_version_info(grid: list[list[int | None]], reserved: list[list[bool]], version: int) -> None:
    if version < 7:
        return
    size = len(grid)
    vbits = _VERSION_STRINGS[version]
    for i in range(18):
        bit = (vbits >> i) & 1
        a = size - 11 + (i % 3)
        b = i // 3
        grid[b][a] = bit
        reserved[b][a] = True
        grid[a][b] = bit
        reserved[a][b] = True


def _mask_bit(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _penalty(matrix: list[list[int]]) -> int:
    n = len(matrix)
    score = 0
    # Rule 1: 5+ consecutive same-color modules
    for line in matrix:
        run = 1
        for i in range(1, n):
            if line[i] == line[i - 1]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    for c in range(n):
        run = 1
        for r in range(1, n):
            if matrix[r][c] == matrix[r - 1][c]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    # Rule 2: 2x2 blocks
    for r in range(n - 1):
        for c in range(n - 1):
            v = matrix[r][c]
            if v == matrix[r][c + 1] == matrix[r + 1][c] == matrix[r + 1][c + 1]:
                score += 3
    # Rule 4: dark/light balance
    dark = sum(sum(row) for row in matrix)
    k = abs((dark * 100) // (n * n) - 50) // 5
    score += k * 10
    return score


def make_qr_matrix(text: str) -> list[list[int]]:
    """Encode UTF-8 text into a 2D QR module matrix (0=light, 1=dark)."""
    payload = text.encode("utf-8")
    version = _select_version(len(payload))
    size = 17 + 4 * version
    grid: list[list[int | None]] = [[None] * size for _ in range(size)]
    reserved: list[list[bool]] = [[False] * size for _ in range(size)]

    # 1. Finder patterns + separators
    _place_finder(grid, reserved, 0, 0)
    _place_finder(grid, reserved, 0, size - 7)
    _place_finder(grid, reserved, size - 7, 0)

    # 2. Alignment patterns
    coords = _ALIGNMENT_COORDS[version]
    for r in coords:
        for c in coords:
            if not reserved[r][c]:
                _place_alignment(grid, reserved, r, c)

    # 3. Timing patterns
    for i in range(8, size - 8):
        val = 1 if i % 2 == 0 else 0
        if not reserved[6][i]:
            grid[6][i] = val
            reserved[6][i] = True
        if not reserved[i][6]:
            grid[i][6] = val
            reserved[i][6] = True

    # 4. Dark module + format reservation
    grid[size - 8][8] = 1
    reserved[size - 8][8] = True
    for i in range(9):
        reserved[8][i] = True
        reserved[i][8] = True
    for i in range(size - 8, size):
        reserved[8][i] = True
        reserved[i][8] = True

    # 5. Version info (versions >= 7)
    _apply_version_info(grid, reserved, version)

    # 6. Data + ECC interleaved bitstream
    data_cw = _encode_data_codewords(payload, version)
    stream = _interleave_blocks(data_cw, version)
    bits: list[int] = []
    for cw in stream:
        for shift in range(7, -1, -1):
            bits.append((cw >> shift) & 1)

    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    grid[r][c] = bits[bit_idx] if bit_idx < len(bits) else 0
                    bit_idx += 1
        col -= 2
        upward = not upward

    # 7. Select optimal mask (0..7)
    best_matrix: list[list[int]] | None = None
    best_score = 10**9
    for mask_id in range(8):
        cand: list[list[int | None]] = [row[:] for row in grid]
        for r in range(size):
            for c in range(size):
                if not reserved[r][c] and _mask_bit(mask_id, r, c):
                    cand[r][c] = 1 - int(cand[r][c] or 0)
        _apply_format(cand, mask_id)
        final_cand = [[int(v or 0) for v in row] for row in cand]
        sc = _penalty(final_cand)
        if sc < best_score:
            best_score = sc
            best_matrix = final_cand

    assert best_matrix is not None
    return best_matrix


def make_qr_svg(
    text: str,
    *,
    border: int = 4,
    dark_color: str = "#090d16",
    light_color: str = "#ffffff",
) -> str:
    """Render UTF-8 text as a crisp, self-contained inline SVG QR code."""
    matrix = make_qr_matrix(text)
    size = len(matrix)
    dim = size + border * 2
    rects: list[str] = []
    for r, row in enumerate(matrix):
        c = 0
        while c < size:
            if row[c]:
                start = c
                while c < size and row[c]:
                    c += 1
                rects.append(f'<rect x="{start + border}" y="{r + border}" width="{c - start}" height="1"/>')
            else:
                c += 1
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="220" height="220" viewBox="0 0 {dim} {dim}" '
        f'shape-rendering="crispEdges" role="img" aria-label="QR Code">'
        f'<rect width="{dim}" height="{dim}" fill="{light_color}"/>'
        f'<g fill="{dark_color}">{"".join(rects)}</g>'
        f"</svg>"
    )
