"""Rebuild Shield.ico and Shield.icns with Python 3 and Pillow 12.3."""
from io import BytesIO
from pathlib import Path
from struct import pack
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent
INK = "#191919"
WHITE = "#fafafa"


def mark(size, mac=False):
    # Draw against a 128-unit grid. Tiny shields use the panel's single 7.
    canvas = max(512, size * 3)
    image = Image.new("RGBA", (canvas, canvas))
    pen = ImageDraw.Draw(image)
    margin = 12 if mac else 2
    unit = (canvas / 128) * (128 - 2 * margin) / 128
    origin = canvas * margin / 128

    def path(points):
        return [(round(origin + unit * x), round(origin + unit * y)) for x, y in points]

    pen.rounded_rectangle(path([(0, 0), (128, 128)]), radius=round(29 * unit), fill=INK,
                          outline="#454545", width=max(1, round(1.3 * unit)))
    right = [(110 - 46 * (i / 80) ** 2, 60 + 68 * i / 80 - 12 * (i / 80) ** 2)
             for i in range(81)]
    shield = [(64, 11), (110, 28)] + right + [(128-x, y) for x, y in right[::-1]] + [(18, 28)]
    pen.polygon(path(shield), fill=WHITE)
    if size < 48:
        pen.polygon(path([(35, 38), (95, 38), (89, 52), (56, 52), (51, 62),
                          (80, 62), (62, 94), (49, 83), (56, 73), (30, 73)]), fill=INK)
    else:
        # Mirrored chamfers and a shared slant tie the three numerals together.
        def glyph(x, points, color):
            pen.polygon(path([(x + dx + (36 - dy) / 8, 41 + dy) for dx, dy in points]), fill=color)

        for x in (24, 50):
            glyph(x, [(0, 6), (6, 0), (22, 0), (22, 8), (9, 8), (9, 13), (18, 13),
                      (22, 17), (22, 31), (17, 36), (5, 36), (0, 31)], INK)
            glyph(x, [(8, 20), (14, 20), (14, 29), (8, 29)], WHITE)
        glyph(76, [(0, 0), (23, 0), (23, 8), (12, 36), (2, 36), (13, 9), (0, 9)], INK)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def png(image):
    buf = BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def dib(image):
    # Legacy icon readers expect a bottom-up BGRA bitmap and a padded AND mask.
    n = image.width
    flipped = image.transpose(Image.Transpose.FLIP_TOP_BOTTOM)
    color = flipped.tobytes("raw", "BGRA")
    stride = ((n + 31) // 32) * 4
    mask = bytearray(stride * n)
    for i, alpha in enumerate(flipped.getchannel("A").tobytes()):
        if not alpha:
            row, col = divmod(i, n)
            mask[row * stride + col // 8] |= 128 >> (col % 8)
    return pack("<IiiHHIIiiii", 40, n, 2 * n, 1, 32, 0, len(color), 0, 0, 0, 0) + color + mask


def build():
    sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
    header = pack("<HHH", 0, 1, len(sizes))
    payload = b""
    for n in sizes:
        bitmap = png(mark(n)) if n == 256 else dib(mark(n))
        offset = 6 + 16 * len(sizes) + len(payload)
        header += pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(bitmap), offset)
        payload += bitmap
    (ROOT / "Shield.ico").write_bytes(header + payload)

    chunks = b""
    for tag, n in [(b"icp4", 16), (b"ic11", 32), (b"icp5", 32), (b"ic12", 64),
                   (b"ic07", 128), (b"ic13", 256), (b"ic08", 256), (b"ic14", 512),
                   (b"ic09", 512), (b"ic10", 1024)]:
        data = png(mark(n, mac=True))
        chunks += tag + pack(">I", 8 + len(data)) + data
    (ROOT / "Shield.icns").write_bytes(b"icns" + pack(">I", 8 + len(chunks)) + chunks)


if __name__ == "__main__":
    build()
