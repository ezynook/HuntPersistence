"""Generate app.ico (shield + crosshair) for Hunt-Persistence using only the Python stdlib."""
import math
import struct
import sys
import zlib

NAVY = (17, 24, 39)
NAVY2 = (31, 41, 55)
GREEN = (16, 185, 129)
GREEN_D = (5, 150, 105)
WHITE = (243, 244, 246)
RED = (239, 68, 68)


def shield_halfwidth(y):
    """Half width of the shield at height y (0..1), or None if outside vertically."""
    top, mid, bottom = 0.10, 0.52, 0.95
    if y < top - 0.04 or y > bottom:
        return None
    if y <= mid:
        return 0.38
    t = (y - mid) / (bottom - mid)
    return 0.38 * (1 - t ** 1.7) ** 0.9


def in_shield(x, y, inset=0.0):
    # shrink around the centre for the inner shield
    cx, cy = 0.5, 0.52
    s = 1.0 - inset
    x = cx + (x - cx) / s
    y = cy + (y - cy) / s
    hw = shield_halfwidth(y)
    if hw is None:
        return False
    dx = abs(x - 0.5)
    if dx > hw:
        return False
    # top edge: gentle notch towards the centre
    top = 0.10 - 0.04 * (1 - dx / 0.38)
    return y >= top


def color_at(x, y):
    if not in_shield(x, y):
        return None
    if not in_shield(x, y, 0.13):
        g = GREEN if y < 0.55 else GREEN_D
        return g + (255,)
    # inner: vertical gradient
    t = min(1.0, max(0.0, (y - 0.1) / 0.8))
    base = tuple(int(NAVY2[i] + (NAVY[i] - NAVY2[i]) * t) for i in range(3))
    cx, cy = 0.5, 0.50
    dx, dy = x - cx, y - cy
    r = math.hypot(dx, dy)
    if r <= 0.055:
        return RED + (255,)
    if 0.155 <= r <= 0.205:
        return WHITE + (255,)
    tick_w = 0.026
    if abs(dx) <= tick_w and 0.075 <= abs(dy) <= 0.27:
        return WHITE + (255,)
    if abs(dy) <= tick_w and 0.075 <= abs(dx) <= 0.25:
        return WHITE + (255,)
    return base + (255,)


def render(n, ss=4):
    px = []
    for j in range(n):
        row = []
        for i in range(n):
            acc = [0, 0, 0, 0]
            for sj in range(ss):
                for si in range(ss):
                    c = color_at((i + (si + 0.5) / ss) / n, (j + (sj + 0.5) / ss) / n)
                    if c:
                        a = c[3]
                        acc[0] += c[0] * a
                        acc[1] += c[1] * a
                        acc[2] += c[2] * a
                        acc[3] += a
            k = ss * ss
            a = acc[3] / k
            if acc[3]:
                row.append((int(acc[0] / acc[3]), int(acc[1] / acc[3]), int(acc[2] / acc[3]), int(round(a))))
            else:
                row.append((0, 0, 0, 0))
        px.append(row)
    return px


def png_bytes(px):
    n = len(px)
    raw = b"".join(b"\x00" + b"".join(struct.pack("BBBB", *p) for p in row) for row in px)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def dib_bytes(px):
    n = len(px)
    hdr = struct.pack("<IiiHHIIiiII", 40, n, n * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    xor = b"".join(b"".join(struct.pack("BBBB", p[2], p[1], p[0], p[3]) for p in row) for row in reversed(px))
    row_bytes = ((n + 31) // 32) * 4
    andmask = b""
    for row in reversed(px):
        out = bytearray(row_bytes)
        for i, p in enumerate(row):
            if p[3] == 0:
                out[i // 8] |= 0x80 >> (i % 8)
        andmask += bytes(out)
    return hdr + xor + andmask


def main(out_ico, out_png):
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    images = []
    for n in sizes:
        px = render(n, 6 if n <= 48 else 4)
        data = png_bytes(px) if n >= 128 else dib_bytes(px)
        images.append((n, data))
        if n == 256:
            with open(out_png, "wb") as f:
                f.write(png_bytes(px))
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    blobs = b""
    for n, data in images:
        entries += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(data), offset + len(blobs))
        blobs += data
    with open(out_ico, "wb") as f:
        f.write(header + entries + blobs)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
