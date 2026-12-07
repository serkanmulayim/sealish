"""A small QR code encoder for the pairing QR (byte mode, error correction level L), with no dependencies.

Why it is written here instead of using a library: Sealish adds no dependencies of its own; it uses only libraries
that Hermes installs. The ``qrcode`` library comes with an optional Hermes extra that is often not installed (for
example, a Hermes set up only for Telegram), and installing it from Sealish could clash with the version that extra
pins. The pairing QR is small and needs one fixed mode, so about 250 lines are enough.

Follows ISO/IEC 18004; the structure follows Project Nayuki's QR Code generator (MIT). Output is checked against
the ``qrcode`` library in tests.
"""

from typing import Optional

# Level L: error-correction codewords per block and number of blocks, by version (index 0 unused).
_ECC_PER_BLOCK = (-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30,
                  30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30)
_NUM_BLOCKS = (-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15,
               16, 17, 18, 19, 19, 20, 21, 22, 24, 25)
_FORMAT_ECL_L = 1  # format-information bits of level L


def _raw_data_modules(ver: int) -> int:
    """Modules available for data and error correction in a version."""
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        result -= (25 * n - 10) * n - 55
        if ver >= 7:
            result -= 36
    return result


def _data_codewords(ver: int) -> int:
    """Data codewords of a version at level L."""
    return _raw_data_modules(ver) // 8 - _ECC_PER_BLOCK[ver] * _NUM_BLOCKS[ver]


def _alignment_positions(ver: int) -> list[int]:
    """Centre coordinates of the alignment patterns."""
    if ver == 1:
        return []
    n = ver // 7 + 2
    step = (ver * 8 + n * 3 + 5) // (n * 4 - 4) * 2
    result = [6] + [ver * 4 + 10 - i * step for i in range(n - 1)][::-1]
    return result


def _gf_mul(x: int, y: int) -> int:
    """Multiplication in GF(2^8) with polynomial 0x11D."""
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    """Reed-Solomon generator polynomial coefficients (highest power first, leading 1 dropped)."""
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: bytes, divisor: list[int]) -> list[int]:
    """Error-correction codewords of one block."""
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _codewords(data: bytes, ver: int) -> list[int]:
    """Data plus error correction, split into blocks and interleaved."""
    num_blocks, ecc_len = _NUM_BLOCKS[ver], _ECC_PER_BLOCK[ver]
    raw = _raw_data_modules(ver) // 8
    short_len = raw // num_blocks
    num_short = num_blocks - raw % num_blocks
    divisor = _rs_divisor(ecc_len)
    blocks, k = [], 0
    for i in range(num_blocks):
        dat = data[k:k + short_len - ecc_len + (0 if i < num_short else 1)]
        k += len(dat)
        ecc = _rs_remainder(dat, divisor)
        if i < num_short:
            dat = bytes(dat) + b"\0"  # placeholder so all blocks have equal length
        blocks.append(list(dat) + ecc)
    out = []
    for i in range(len(blocks[0])):
        for j, block in enumerate(blocks):
            if i != short_len - ecc_len or j >= num_short:  # skip the placeholders
                out.append(block[i])
    return out


class _Matrix:
    """The module grid and which modules are function patterns."""

    def __init__(self, ver: int) -> None:
        self.ver = ver  # QR version
        self.size = ver * 4 + 17  # modules per side
        self.dark = [[False] * self.size for _ in range(self.size)]  # module colours
        self.fixed = [[False] * self.size for _ in range(self.size)]  # function-pattern modules

    def set(self, x: int, y: int, dark: bool) -> None:
        """Set a function-pattern module."""
        self.dark[y][x] = dark
        self.fixed[y][x] = True

    def function_patterns(self) -> None:
        """Timing, finder, alignment, format (placeholder) and version patterns."""
        for i in range(self.size):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (self.size - 4, 3), (3, self.size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < self.size and 0 <= y < self.size:
                        self.set(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        pos = _alignment_positions(self.ver)
        last = len(pos) - 1
        for i, ax in enumerate(pos):
            for j, ay in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0)
        if self.ver >= 7:
            rem = self.ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.ver << 12 | rem
            for i in range(18):
                bit = (bits >> i) & 1 == 1
                a, b = self.size - 11 + i % 3, i // 3
                self.set(a, b, bit)
                self.set(b, a, bit)

    def format_bits(self, mask: int) -> None:
        """Draw the format information (level L and the mask)."""
        data = _FORMAT_ECL_L << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 == 1
        for i in range(6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(8):
            self.set(self.size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, self.size - 15 + i, bit(i))
        self.set(8, self.size - 8, True)  # the dark module

    def codewords(self, data: list[int]) -> None:
        """Place the codeword bits in the zigzag order."""
        i = 0
        right = self.size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(self.size):
                for j in range(2):
                    x = right - j
                    upward = (right + 1) & 2 == 0
                    y = self.size - 1 - vert if upward else vert
                    if not self.fixed[y][x] and i < len(data) * 8:
                        self.dark[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply_mask(self, mask: int) -> None:
        """XOR one of the 8 mask patterns onto the data modules (applying it twice undoes it)."""
        tests = (lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
                 lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
                 lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
                 lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)
        for y in range(self.size):
            for x in range(self.size):
                if not self.fixed[y][x] and tests[mask](x, y):
                    self.dark[y][x] = not self.dark[y][x]

    def penalty(self) -> int:
        """Standard penalty score (lower is easier to scan)."""
        n, grid, score = self.size, self.dark, 0
        lines = grid + [list(col) for col in zip(*grid)]
        for line in lines:  # runs of 5+ same-colour modules
            run, prev = 0, None
            for m in line:
                run = run + 1 if m == prev else 1
                prev = m
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
        for y in range(n - 1):  # 2×2 blocks of one colour
            for x in range(n - 1):
                c = grid[y][x]
                if c == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1]:
                    score += 3
        pattern_a = [True, False, True, True, True, False, True, False, False, False, False]
        pattern_b = pattern_a[::-1]
        for line in lines:  # finder-like patterns
            for i in range(n - 10):
                window = line[i:i + 11]
                if window == pattern_a or window == pattern_b:
                    score += 40
        dark, total = sum(sum(row) for row in grid), n * n  # balance of dark and light
        score += ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10
        return score


def encode(text: str, mask: Optional[int] = None) -> list[list[bool]]:
    """QR matrix (True = dark) for ``text`` at level L; ``mask`` forces one mask pattern (tests only)."""
    data = text.encode()
    for ver in range(1, 41):
        count_bits = 8 if ver < 10 else 16
        if 4 + count_bits + 8 * len(data) <= _data_codewords(ver) * 8:
            break
    else:
        raise ValueError("text too long for a QR code")
    capacity = _data_codewords(ver) * 8
    bits = [0, 1, 0, 0] + [(len(data) >> i) & 1 for i in reversed(range(count_bits))]
    for b in data:
        bits += [(b >> i) & 1 for i in reversed(range(8))]
    bits += [0] * min(4, capacity - len(bits))
    bits += [0] * (-len(bits) % 8)
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(words) < capacity // 8:
        words.append(pad)
        pad ^= 0xEC ^ 0x11
    matrix = _Matrix(ver)
    matrix.function_patterns()
    matrix.codewords(_codewords(bytes(words), ver))
    best = mask
    if best is None:  # pick the mask with the lowest penalty
        scores = []
        for m in range(8):
            matrix.apply_mask(m)
            matrix.format_bits(m)
            scores.append(matrix.penalty())
            matrix.apply_mask(m)
        best = scores.index(min(scores))
    matrix.apply_mask(best)
    matrix.format_bits(best)
    return matrix.dark


def terminal(text: str) -> str:
    """The QR as terminal text: two module rows per line (half blocks), black on an explicit white background,
    with a 2-module quiet zone, so it scans on dark and light terminals alike."""
    grid = encode(text)
    n = len(grid)
    border = 2
    size = n + 2 * border
    dark = lambda x, y: 0 <= x - border < n and 0 <= y - border < n and grid[y - border][x - border]
    lines = []
    for y in range(0, size, 2):
        cells = []
        for x in range(size):
            top, bottom = dark(x, y), (y + 1 < size and dark(x, y + 1))
            # Foreground = top module, background = bottom module; 30/40 black, 97/107 bright white.
            cells.append(f"\x1b[{30 if top else 97};{40 if bottom else 107}m▀")
        lines.append("".join(cells) + "\x1b[0m")
    return "\n".join(lines)
