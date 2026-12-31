"""QR codes, so that no other program is needed for them.

Bytes only, and the low level of error correction: the code is shown on a
screen, where nothing gets lost, and stays small enough to scan.
"""

# Of version 1 to 40, for the low level: the check bytes of each block, and
# how many blocks there are
CHECKS = (7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30)
BLOCKS = (1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25)

# The empty border that a reader needs
BORDER = 4

MASKS = (
    lambda x, y: (x + y) % 2,
    lambda x, y: y % 2,
    lambda x, y: x % 3,
    lambda x, y: (x + y) % 3,
    lambda x, y: (x // 3 + y // 2) % 2,
    lambda x, y: x * y % 2 + x * y % 3,
    lambda x, y: (x * y % 2 + x * y % 3) % 2,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2,
)


def times(one, other):
    """Multiply in the field that the check bytes are counted in."""
    found = 0

    for bit in range(7, -1, -1):
        found = (found << 1) ^ ((found >> 7) * 0x11D)
        found ^= ((other >> bit) & 1) * one

    return found


def check_bytes(data, count):
    """Return the check bytes of a block."""
    divisor = [0] * (count - 1) + [1]
    root = 1

    for _ in range(count):
        for index in range(count):
            divisor[index] = times(divisor[index], root) ^ (divisor[index + 1] if index + 1 < count else 0)

        root = times(root, 2)

    found = [0] * count

    for byte in data:
        factor = byte ^ found.pop(0)
        found.append(0)
        found = [one ^ times(part, factor) for one, part in zip(found, divisor)]

    return found


def room(version):
    """Return how many bytes a version holds, with the check bytes."""
    bits = (16 * version + 128) * version + 64

    if version >= 2:
        marks = version // 7 + 2
        bits -= (25 * marks - 10) * marks - 55

    return (bits - (36 if version >= 7 else 0)) // 8


def words(version, data):
    """Return all bytes of the code, None when the version is too small."""
    size = CHECKS[version - 1]
    blocks = BLOCKS[version - 1]
    whole = room(version)
    space = whole - size * blocks
    bits = "0100" + format(len(data), "08b" if version < 10 else "016b") + "".join(format(byte, "08b") for byte in data)

    if len(bits) > space * 8:
        return None

    bits += "0" * min(4, space * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    filled = [int(bits[index:index + 8], 2) for index in range(0, len(bits), 8)]
    filled += [0xEC if index % 2 == 0 else 0x11 for index in range(space - len(filled))]

    # The last blocks have one byte more, when it does not come out even
    short = blocks - whole % blocks
    length = whole // blocks - size
    parts = []

    for number in range(blocks):
        end = length + (number >= short)
        parts.append(filled[:end])
        filled = filled[end:]

    checks = [check_bytes(part, size) for part in parts]
    found = [part[index] for index in range(length + 1) for part in parts if index < len(part)]
    return found + [check[index] for index in range(size) for check in checks]


class Code:
    """The dots of one code, True is a dark one."""

    def __init__(self, version):
        self.version = version
        self.size = version * 4 + 17
        self.dots = [[False] * self.size for _ in range(self.size)]
        self.fixed = [[False] * self.size for _ in range(self.size)]
        self.patterns()

    def put(self, x, y, dark):
        """Set a dot that has nothing to do with the content."""
        self.dots[y][x] = bool(dark)
        self.fixed[y][x] = True

    def patterns(self):
        """Draw what a reader finds the code by."""
        for index in range(self.size):
            self.put(6, index, index % 2 == 0)
            self.put(index, 6, index % 2 == 0)

        for left, top in ((3, 3), (self.size - 4, 3), (3, self.size - 4)):
            for down in range(-4, 5):
                for right in range(-4, 5):
                    if 0 <= left + right < self.size and 0 <= top + down < self.size:
                        self.put(left + right, top + down, max(abs(right), abs(down)) not in (2, 4))

        spots = self.marks()

        for across, left in enumerate(spots):
            for along, top in enumerate(spots):
                # Three corners have a large mark already
                if (across, along) in ((0, 0), (0, len(spots) - 1), (len(spots) - 1, 0)):
                    continue

                for down in range(-2, 3):
                    for right in range(-2, 3):
                        self.put(left + right, top + down, max(abs(right), abs(down)) != 1)

        self.format(0)

        if self.version >= 7:
            rest = self.version

            for _ in range(12):
                rest = (rest << 1) ^ ((rest >> 11) * 0x1F25)

            bits = self.version << 12 | rest

            for index in range(18):
                one, other = self.size - 11 + index % 3, index // 3
                self.put(one, other, bits >> index & 1)
                self.put(other, one, bits >> index & 1)

    def marks(self):
        """Return where the small marks are, the same for both ways."""
        if self.version == 1:
            return []

        count = self.version // 7 + 2
        step = 26 if self.version == 32 else (self.version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
        return [6] + [self.size - 7 - index * step for index in range(count - 1)][::-1]

    def format(self, mask):
        """Write which mask there is, and the level."""
        # The low level is 1
        data = 1 << 3 | mask
        rest = data

        for _ in range(10):
            rest = (rest << 1) ^ ((rest >> 9) * 0x537)

        bits = [((data << 10 | rest) ^ 0x5412) >> index & 1 for index in range(15)]
        first = [(8, index) for index in range(6)] + [(8, 7), (8, 8), (7, 8)] + [(14 - index, 8) for index in range(9, 15)]
        second = [(self.size - 1 - index, 8) for index in range(8)] + [(8, self.size - 15 + index) for index in range(8, 15)]

        for spots in (first, second):
            for (x, y), bit in zip(spots, bits):
                self.put(x, y, bit)

        self.put(8, self.size - 8, True)

    def fill(self, data):
        """Write the content, from the right in columns of two."""
        bits = [byte >> bit & 1 for byte in data for bit in range(7, -1, -1)]
        place = 0

        for right in range(self.size - 1, 0, -2):
            # The column with the fixed dots is left out
            right -= right <= 6

            for step in range(self.size):
                y = self.size - 1 - step if (right + 1) & 2 == 0 else step

                for x in (right, right - 1):
                    if not self.fixed[y][x] and place < len(bits):
                        self.dots[y][x] = bool(bits[place])
                        place += 1

    def masked(self, mask):
        """Return the dots with a mask over the content."""
        wanted = MASKS[mask]
        self.format(mask)
        return [[dot != (not self.fixed[y][x] and wanted(x, y) == 0) for x, dot in enumerate(row)] for y, row in enumerate(self.dots)]

    def cost(self, dots):
        """Return how hard it is to read."""
        found = 0
        rows = ["".join("1" if dot else "0" for dot in row) for row in dots]

        for row in rows + ["".join(column) for column in zip(*rows)]:
            length = 0

            for index, dot in enumerate(row):
                length = length + 1 if index and dot == row[index - 1] else 1
                found += 3 if length == 5 else 1 if length > 5 else 0

            for look in ("10111010000", "00001011101"):
                start = row.find(look)

                while start >= 0:
                    found += 40
                    start = row.find(look, start + 1)

        for one, other in zip(rows, rows[1:]):
            found += 3 * sum(len(set(one[x:x + 2] + other[x:x + 2])) == 1 for x in range(self.size - 1))

        dark = sum(row.count("1") for row in rows)
        return found + 10 * (abs(dark * 20 - self.size ** 2 * 10) // self.size ** 2)


def rows_of(text, border=BORDER):
    """Return a QR code as rows of 0 and 1, with its border; none if too long."""
    data = text.encode("utf-8")

    for version in range(1, 41):
        filled = words(version, data)

        if filled:
            break
    else:
        return []

    code = Code(version)
    code.fill(filled)
    best = min((code.masked(mask) for mask in range(8)), key=code.cost)
    empty = ["0" * (code.size + 2 * border)] * border
    return empty + ["0" * border + "".join("1" if dot else "0" for dot in row) + "0" * border for row in best] + empty


def picture(text):
    """Return a QR code as lines for a terminal, two rows in each.

    What is light in the code is drawn, for a terminal with a dark ground. Its
    border is smaller, to fit on the screen.
    """
    rows = rows_of(text, 2)

    if not rows:
        return []

    rows += [["1"] * len(rows[0])] if len(rows) % 2 else []
    signs = {("0", "0"): "\u2588", ("0", "1"): "\u2580", ("1", "0"): "\u2584", ("1", "1"): " "}
    return ["".join(signs[pair] for pair in zip(above, below)) for above, below in zip(rows[::2], rows[1::2])]
