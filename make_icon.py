#!/usr/bin/env python3
"""
make_icon.py - draw the icon of the .exe: a shield with an "extract" arrow.

    python make_icon.py        writes rpaextract_hardened.ico

You only need this to change the drawing. PyInstaller reads the .ico file.

HOW IT WORKS
We do not draw lines: for every point of the image we ask "is this point inside
the shield? the arrow? the tray?" and choose its colour. Coordinates go from
0 to 1, so the same drawing works at every size:

    (0,0) ------> x
      |
      v  y      (1,1) is the bottom right corner
"""

import os
import struct

# Windows uses small sizes in lists and large ones on the desktop.
SIZES = (16, 24, 32, 48, 64, 128, 256)

BORDER = (13, 59, 82)            # colours are (red, green, blue), 0 to 255
TOP = (38, 166, 154)
BOTTOM = (18, 104, 130)
WHITE = (255, 255, 255)


def in_shield(x, y):
    side = abs(x - 0.5)                      # distance from the middle line
    top_edge = 0.03 + 0.10 * (side / 0.43) ** 1.5
    if y < top_edge or y > 0.98:
        return False
    if y < 0.45:
        return side <= 0.43                  # straight sides
    down = (y - 0.45) / 0.53                 # 0 to 1: the part that narrows
    return side <= 0.43 * (1 - down ** 2) ** 0.8


def in_arrow(x, y):
    side = abs(x - 0.5)
    shaft = side <= 0.065 and 0.20 <= y <= 0.44
    head = 0.40 <= y <= 0.60 and side <= 0.18 * (0.60 - y) / 0.20
    return shaft or head


def in_tray(x, y):
    side = abs(x - 0.5)
    outside = side <= 0.22 and 0.52 <= y <= 0.72
    hollow = side <= 0.15 and y <= 0.65
    return outside and not hollow


def colour_at(x, y):
    """The colour of one point, or None where the icon is transparent."""
    if not in_shield(x, y):
        return None
    if in_arrow(x, y) or in_tray(x, y):
        return WHITE
    # The same shield, 12% smaller, leaves a border around it.
    if not in_shield(0.5 + (x - 0.5) / 0.88, 0.5 + (y - 0.5) / 0.88):
        return BORDER
    # Gradient: mix the two colours, depending on the height.
    return tuple(round(a + (b - a) * y) for a, b in zip(TOP, BOTTOM))


def draw(size):
    """Return the pixels, row by row from the top, as (r, g, b, alpha)."""
    # Anti-aliasing: average several points per pixel for smooth edges.
    points = 8 if size <= 64 else 4
    total = points * points
    rows = []
    for row in range(size):
        pixels = []
        for column in range(size):
            colours = []
            for i in range(total):
                x = (column + (i % points + 0.5) / points) / size
                y = (row + (i // points + 0.5) / points) / size
                colour = colour_at(x, y)
                if colour:
                    colours.append(colour)
            if colours:
                average = [round(sum(c[k] for c in colours) / len(colours)) for k in range(3)]
                pixels.append((*average, round(255 * len(colours) / total)))
            else:
                pixels.append((0, 0, 0, 0))
        rows.append(pixels)
    return rows


def as_bitmap(rows):
    """Encode one image in the format used inside .ico files."""
    size = len(rows)
    # The height is doubled, because a black and white mask follows the image.
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    # Bitmaps are stored from bottom to top, with blue first.
    pixels = b"".join(bytes((b, g, r, a)) for row in reversed(rows) for r, g, b, a in row)
    # An empty mask: transparency already comes from alpha. Each of its rows
    # uses 1 bit per pixel, rounded up to a multiple of 4 bytes.
    mask = bytes((size + 31) // 32 * 4 * size)
    return header + pixels + mask


def make_icon():
    """An .ico file is a table of contents followed by the images."""
    images = [as_bitmap(draw(size)) for size in SIZES]
    contents = struct.pack("<HHH", 0, 1, len(images))
    position = len(contents) + 16 * len(images)
    for size, image in zip(SIZES, images):
        # Sizes are stored in one byte, where 0 means 256.
        contents += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32,
                                len(image), position)
        position += len(image)
    return contents + b"".join(images)


if __name__ == "__main__":
    target = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "rpaextract_hardened.ico")
    with open(target, "wb") as file:
        file.write(make_icon())
    print("created", target)
