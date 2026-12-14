"""         One planet left, few brains remaining—let’s stop wasting both
     ┏┓ ╻╺┳╸╻  ╻┏━╸┏━╸                       (c)2009-2026 by Gunther Voet
     ┣┻┓┃ ┃ ┃  ┃┣╸ ┣╸                                 All Rights Reserved
     ┗━┛╹ ╹ ┗━╸╹╹  ┗━╸              github.com/gowildchild/BitlifeCrisis/
          ╭─╴╭─╮╷╭─╮╷╭─╮   
          │  ├┬╯│╰─╮│╰─╮   
btlc.qr   ╰─╴╵╰╴╵╰─╯╵╰─╯ 

Zero-dependency QR Code generator (Byte mode, ECC Level L, Versions 1..10)
rendering crisp Unicode half-block QR codes in the terminal and standalone
SVG strings for Django / web dashboards.
"""

from __future__ import annotations

from typing import List, Tuple

# QR Version 1..10 capacities (Byte mode, ECC Level L) and RS block geometry:
# version -> (size, data_codewords, ec_codewords_per_block, num_blocks, alignment_centers)
_QR_VERSIONS: List[Tuple[int, int, int, int, List[int]]] = [
    (21, 17, 7, 1, []),
    (25, 32, 10, 1, [6, 18]),
    (29, 53, 15, 1, [6, 22]),
    (33, 78, 20, 1, [6, 26]),
    (37, 106, 26, 1, [6, 30]),
    (41, 134, 18, 2, [6, 34]),
    (45, 154, 20, 2, [6, 22, 38]),
    (49, 192, 24, 2, [6, 24, 42]),
    (53, 230, 30, 2, [6, 26, 46]),
    (57, 271, 18, 4, [6, 28, 50]),
]

# GF(256) log / exp tables for QR polynomial 0x11D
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
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, factor)
        poly = nxt
    return poly

def _rs_remainder(data: List[int], ec_len: int) -> List[int]:
    gen = _rs_generator_poly(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data):]

def _encode_codewords(payload: bytes) -> Tuple[int, List[int], List[int]]:
    n = len(payload)
    ver_idx = -1
    for idx, (_sz, cap, _ec, _blk, _al) in enumerate(_QR_VERSIONS):
        header_bytes = 2 if idx < 9 else 3
        if n + header_bytes <= cap:
            ver_idx = idx
            break
    if ver_idx < 0:
        raise ValueError(f"Payload too long ({n} bytes) for compact QR (max 268 bytes).")

    size, data_cap, ec_per_block, num_blocks, align = _QR_VERSIONS[ver_idx]
    bits: List[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(n, 8 if ver_idx < 9 else 16)
    for b in payload:
        push_bits(b, 8)
    push_bits(0, min(4, data_cap * 8 - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)

    data_bytes = [
        sum(bits[i + b] << (7 - b) for b in range(8))
        for i in range(0, len(bits), 8)
    ]
    pad_cycle = (0xEC, 0x11)
    p_idx = 0
    while len(data_bytes) < data_cap:
        data_bytes.append(pad_cycle[p_idx & 1])
        p_idx += 1

    # Split into RS blocks and interleave
    base_len, extra = divmod(data_cap, num_blocks)
    blocks: List[List[int]] = []
    ec_blocks: List[List[int]] = []
    cursor = 0
    for b_i in range(num_blocks):
        blen = base_len + (1 if b_i >= num_blocks - extra else 0)
        blk = data_bytes[cursor : cursor + blen]
        cursor += blen
        blocks.append(blk)
        ec_blocks.append(_rs_remainder(blk, ec_per_block))

    final_cw: List[int] = []
    max_data = max(len(b) for b in blocks)
    for col in range(max_data):
        for blk in blocks:
            if col < len(blk):
                final_cw.append(blk[col])
    for col in range(ec_per_block):
        for ec in ec_blocks:
            final_cw.append(ec[col])

    return size, align, final_cw
def _build_qr_matrix(data: str) -> List[List[int]]:
    raw = data.encode("utf-8")
    size, align_centers, codewords = _encode_codewords(raw)
    grid: List[List[int]] = [[-1] * size for _ in range(size)]
    reserved: List[List[bool]] = [[False] * size for _ in range(size)]

    def set_mod(r: int, c: int, val: int, lock: bool = True) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            if lock:
                reserved[r][c] = True

    def place_finder(r0: int, c0: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = r0 + dr, c0 + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_core = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_mod(r, c, 1 if (in_outer and (on_border or in_core)) else 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if (i % 2 == 0) else 0
        set_mod(6, i, bit)
        set_mod(i, 6, bit)

    # Alignment patterns
    for r_c in align_centers:
        for c_c in align_centers:
            if reserved[r_c][c_c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (max(abs(dr), abs(dc)) in (0, 2)) else 0
                    set_mod(r_c + dr, c_c + dc, val)

    # Reserve format info & dark module
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
        reserved[size - 1 - i][8] = True
    set_mod(size - 8, 8, 1)

    # Zig-zag bit placement with Mask 0 ((r + c) % 2 == 0)
    bit_stream: List[int] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bit_stream.append((cw >> shift) & 1)

    b_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[row][c]:
                    bit = bit_stream[b_idx] if b_idx < len(bit_stream) else 0
                    b_idx += 1
                    if (row + c) % 2 == 0:
                        bit ^= 1
                    grid[row][c] = bit
        upward = not upward
        col -= 2

    # Format info bits for ECC Level L (01) + Mask 0 (000) -> 0x77C4 (MSB first)
    fmt_bits = [(0x77C4 >> shift) & 1 for shift in range(14, -1, -1)]
    coords_a = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    coords_b = [
        (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
        (size - 5, 8), (size - 6, 8), (size - 7, 8),
        (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
        (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
    ]
    for i, b in enumerate(fmt_bits):
        ra, ca = coords_a[i]
        rb, cb = coords_b[i]
        grid[ra][ca] = b
        grid[rb][cb] = b

    return grid


def render_terminal_qr(data: str, quiet_zone: int = 2) -> str:
    """Render a compact, camera-scannable QR code using Unicode half-blocks."""
    mat = _build_qr_matrix(data)
    n = len(mat)
    padded_size = n + quiet_zone * 2
    padded = [[0] * padded_size for _ in range(padded_size)]
    for r in range(n):
        for c in range(n):
            padded[r + quiet_zone][c + quiet_zone] = mat[r][c]

    lines: List[str] = []
    for r in range(0, padded_size, 2):
        row_chars: List[str] = []
        for c in range(padded_size):
            top = padded[r][c]
            bot = padded[r + 1][c] if (r + 1) < padded_size else 0
            # Invert for dark-on-light terminal readability (light background blocks)
            if top == 0 and bot == 0:
                row_chars.append("█")
            elif top == 0 and bot == 1:
                row_chars.append("▀")
            elif top == 1 and bot == 0:
                row_chars.append("▄")
            else:
                row_chars.append(" ")
        lines.append("".join(row_chars))
    return "\n".join(lines)


def render_svg_qr(data: str, scale: int = 6, quiet_zone: int = 2) -> str:
    """Render a standalone SVG QR code for Django templates & web dashboards."""
    mat = _build_qr_matrix(data)
    n = len(mat)
    dim = (n + quiet_zone * 2) * scale
    rects: List[str] = [
        f'<rect width="{dim}" height="{dim}" fill="#ffffff"/>'
    ]
    for r in range(n):
        for c in range(n):
            if mat[r][c] == 1:
                x = (c + quiet_zone) * scale
                y = (r + quiet_zone) * scale
                rects.append(
                    f'<rect x="{x}" y="{y}" width="{scale}" height="{scale}" fill="#111827"/>'
                )
    return (
        f'<svg xmlns="http://w3.org" viewBox="0 0 {dim} {dim}" '
        f'width="{dim}" height="{dim}" shape-rendering="crispEdges">'
        + "".join(rects)
        + "</svg>"
    )
