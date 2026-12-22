"""Pure-Python PNG renderer for a network `Diagram` (no Pillow: the portable bundle ships boto3 and openpyxl only).

It draws exactly the shapes `netdiagram.build` produced, with the same geometry as `netdiagram.to_svg`, onto an RGB
canvas and writes the PNG with zlib + struct. Text uses a small bitmap font designed for this project (5x7 glyphs,
anti-aliased by box-filter coverage so it stays readable at any size); its advance matches `netdiagram.CHAR_W`, so
the text fits the boxes the layout sized.
"""
from __future__ import annotations

import math
import struct
import zlib

from .netdiagram import CHAR_W, LINE_STYLE, PALETTE, TEXT_STYLE, Box, Diagram, Line, Text, clean

BANNER_H = 22              # logical px of the marking strip at the top and bottom
MAX_PIXELS = 40_000_000    # canvas guard: ~120 MB of RGB
UNIT = 10.0                # font px / UNIT = output px per glyph grid unit (12 px type -> 1.2 px cells, 6 px wide)

# ---- the font: 5 columns wide, rows 0-6 above the baseline, rows 7-8 descenders --------------------------------
# One block per glyph: "<char> <first row>" then its rows ('#' = ink); blocks are separated by blank lines.
_FONT = """
A 0
.###.
#...#
#...#
#####
#...#
#...#
#...#

B 0
####.
#...#
#...#
####.
#...#
#...#
####.

C 0
.####
#....
#....
#....
#....
#....
.####

D 0
####.
#...#
#...#
#...#
#...#
#...#
####.

E 0
#####
#....
#....
####.
#....
#....
#####

F 0
#####
#....
#....
####.
#....
#....
#....

G 0
.####
#....
#....
#..##
#...#
#...#
.###.

H 0
#...#
#...#
#...#
#####
#...#
#...#
#...#

I 0
.###.
..#..
..#..
..#..
..#..
..#..
.###.

J 0
..###
...#.
...#.
...#.
...#.
#..#.
.##..

K 0
#...#
#..#.
#.#..
##...
#.#..
#..#.
#...#

L 0
#....
#....
#....
#....
#....
#....
#####

M 0
#...#
##.##
#.#.#
#.#.#
#...#
#...#
#...#

N 0
#...#
##..#
#.#.#
#..##
#...#
#...#
#...#

O 0
.###.
#...#
#...#
#...#
#...#
#...#
.###.

P 0
####.
#...#
#...#
####.
#....
#....
#....

Q 0
.###.
#...#
#...#
#...#
#.#.#
#..#.
.##.#

R 0
####.
#...#
#...#
####.
#.#..
#..#.
#...#

S 0
.####
#....
#....
.###.
....#
....#
####.

T 0
#####
..#..
..#..
..#..
..#..
..#..
..#..

U 0
#...#
#...#
#...#
#...#
#...#
#...#
.###.

V 0
#...#
#...#
#...#
#...#
#...#
.#.#.
..#..

W 0
#...#
#...#
#...#
#.#.#
#.#.#
##.##
#...#

X 0
#...#
#...#
.#.#.
..#..
.#.#.
#...#
#...#

Y 0
#...#
#...#
.#.#.
..#..
..#..
..#..
..#..

Z 0
#####
....#
...#.
..#..
.#...
#....
#####

0 0
.###.
#...#
#..##
#.#.#
##..#
#...#
.###.

1 0
..#..
.##..
..#..
..#..
..#..
..#..
.###.

2 0
.###.
#...#
....#
...#.
..#..
.#...
#####

3 0
####.
....#
....#
.###.
....#
....#
####.

4 0
...#.
..##.
.#.#.
#..#.
#####
...#.
...#.

5 0
#####
#....
####.
....#
....#
#...#
.###.

6 0
.###.
#....
#....
####.
#...#
#...#
.###.

7 0
#####
....#
...#.
..#..
.#...
.#...
.#...

8 0
.###.
#...#
#...#
.###.
#...#
#...#
.###.

9 0
.###.
#...#
#...#
.####
....#
....#
.###.

a 2
.###.
....#
.####
#...#
.####

b 0
#....
#....
####.
#...#
#...#
#...#
####.

c 2
.###.
#...#
#....
#...#
.###.

d 0
....#
....#
.####
#...#
#...#
#...#
.####

e 2
.###.
#...#
#####
#....
.###.

f 0
..##.
.#..#
.#...
###..
.#...
.#...
.#...

g 2
.####
#...#
#...#
#...#
.####
....#
.###.

h 0
#....
#....
####.
#...#
#...#
#...#
#...#

i 0
..#..
.....
.##..
..#..
..#..
..#..
.###.

j 0
...#.
.....
..##.
...#.
...#.
...#.
...#.
#..#.
.##..

k 0
#....
#....
#..#.
#.#..
##...
#.#..
#..#.

l 0
.##..
..#..
..#..
..#..
..#..
..#..
.###.

m 2
##.#.
#.#.#
#.#.#
#.#.#
#.#.#

n 2
####.
#...#
#...#
#...#
#...#

o 2
.###.
#...#
#...#
#...#
.###.

p 2
####.
#...#
#...#
#...#
####.
#....
#....

q 2
.####
#...#
#...#
#...#
.####
....#
....#

r 2
#.##.
##..#
#....
#....
#....

s 2
.####
#....
.###.
....#
####.

t 0
.#...
.#...
###..
.#...
.#...
.#..#
..##.

u 2
#...#
#...#
#...#
#...#
.####

v 2
#...#
#...#
#...#
.#.#.
..#..

w 2
#...#
#...#
#.#.#
#.#.#
.#.#.

x 2
#...#
.#.#.
..#..
.#.#.
#...#

y 2
#...#
#...#
#...#
#...#
.####
....#
.###.

z 2
#####
...#.
..#..
.#...
#####

! 0
..#..
..#..
..#..
..#..
..#..
.....
..#..

" 0
.#.#.
.#.#.
.#.#.

# 0
.#.#.
.#.#.
#####
.#.#.
#####
.#.#.
.#.#.

$ 0
..#..
.####
#.#..
.###.
..#.#
####.
..#..

% 0
##..#
##..#
...#.
..#..
.#...
#..##
#..##

& 0
.##..
#..#.
#.#..
.#...
#.#.#
#..#.
.##.#

' 0
..#..
..#..
.#...

( 0
...#.
..#..
.#...
.#...
.#...
..#..
...#.

) 0
.#...
..#..
...#.
...#.
...#.
..#..
.#...

* 1
#.#.#
.###.
#####
.###.
#.#.#

+ 1
..#..
..#..
#####
..#..
..#..

, 6
..#..
..#..
.#...

- 3
.###.

. 6
..#..

/ 0
....#
....#
...#.
..#..
.#...
#....
#....

: 2
..#..
.....
.....
.....
..#..

; 2
..#..
.....
.....
.....
..#..
..#..
.#...

< 1
...#.
..#..
.#...
..#..
...#.

= 2
#####
.....
#####

> 1
.#...
..#..
...#.
..#..
.#...

? 0
.###.
#...#
....#
...#.
..#..
.....
..#..

@ 0
.###.
#...#
#.###
#.#.#
#.###
#....
.###.

[ 0
.###.
.#...
.#...
.#...
.#...
.#...
.###.

\\ 0
#....
#....
.#...
..#..
...#.
....#
....#

] 0
.###.
...#.
...#.
...#.
...#.
...#.
.###.

^ 0
..#..
.#.#.
#...#

_ 8
#####

` 0
.#...
..#..

{ 0
..##.
..#..
..#..
.#...
..#..
..#..
..##.

| 0
..#..
..#..
..#..
..#..
..#..
..#..
..#..

} 0
.##..
..#..
..#..
...#.
..#..
..#..
.##..

~ 3
.##.#
#.##.
"""


def _parse_font() -> dict:
    out = {}
    for block in _FONT.strip("\n").split("\n\n"):
        lines = block.strip("\n").split("\n")
        ch, first = lines[0][0], int(lines[0][2:])
        rows = lines[1:]
        out[ch] = (first, tuple(sum(1 << (4 - i) for i, c in enumerate(r) if c == "#") for r in rows))
    return out


FONT = _parse_font()          # printable ASCII 33..126; the space has no ink


def _hex(c: str) -> tuple:
    c = c.lstrip("#")
    return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)


def _axis(n_out: int, units: int, us: float) -> list:
    """For each output pixel the (source cell, overlap fraction of the pixel) pairs along one axis."""
    res = []
    for i in range(n_out):
        lo, hi = i / us, (i + 1) / us
        res.append([(c, (min(c + 1, hi) - max(c, lo)) * us) for c in range(max(0, int(lo)), min(units, int(math.ceil(hi))))
                    if min(c + 1, hi) > max(c, lo)])
    return res


class _Glyphs:
    """Coverage maps per (char, output px size), built once: [(dx, dy, alpha)] for each ink pixel."""

    def __init__(self):
        self.cache = {}

    def get(self, ch: str, size: float):
        key = (ch, round(size, 2))
        hit = self.cache.get(key)
        if hit is not None:
            return hit
        spec = FONT.get(ch)
        entries = []
        if spec:
            first, rows = spec
            us = size / UNIT
            nw, nh = int(math.ceil(5 * us)) + 1, int(math.ceil((first + len(rows)) * us)) + 1
            cols, rws = _axis(nw, 5, us), _axis(nh, first + len(rows), us)
            for j in range(nh):
                for i in range(nw):
                    cov = 0.0
                    for r, wr in rws[j]:
                        if r < first:
                            continue
                        bits = rows[r - first]
                        for c, wc in cols[i]:
                            if bits >> (4 - c) & 1:
                                cov += wr * wc
                    a = min(1.0, cov * 1.25)    # a little heavier than exact coverage: thin type stays legible
                    if a > 0.04:
                        entries.append((i, j, a))
        self.cache[key] = entries
        return entries


_GLYPHS = _Glyphs()


class _Canvas:
    def __init__(self, w: int, h: int):
        self.w, self.h = w, h
        self.rows = [bytearray(b"\xff" * (w * 3)) for _ in range(h)]

    def rect(self, x0, y0, x1, y1, rgb) -> None:
        x0, x1, y0, y1 = max(0, x0), min(self.w, x1), max(0, y0), min(self.h, y1)
        if x1 <= x0:
            return
        chunk = bytes(rgb) * (x1 - x0)
        for y in range(y0, y1):
            self.rows[y][x0 * 3:x1 * 3] = chunk

    def rrect(self, x0, y0, x1, y1, r, rgb) -> None:
        """Filled rounded rectangle, one span per row."""
        r = max(0, min(r, (x1 - x0) // 2, (y1 - y0) // 2))
        for y in range(y0, y1):
            inset = 0
            if r and (y < y0 + r or y >= y1 - r):
                dy = (y0 + r - y - 0.5) if y < y0 + r else (y - (y1 - r) + 0.5)
                inset = int(math.ceil(r - math.sqrt(max(0.0, r * r - dy * dy))))
            self.rect(x0 + inset, y, x1 - inset, y + 1, rgb)

    def disc(self, cx, cy, r, rgb) -> None:
        for y in range(int(cy - r), int(cy + r) + 1):
            half = r * r - (y + 0.5 - cy) ** 2
            if half > 0:
                d = math.sqrt(half)
                self.rect(int(round(cx - d)), y, int(round(cx + d)), y + 1, rgb)

    def put(self, x, y, rgb, a) -> None:
        if 0 <= x < self.w and 0 <= y < self.h:
            row, i = self.rows[y], x * 3
            for k in range(3):
                row[i + k] = int(row[i + k] + (rgb[k] - row[i + k]) * a + 0.5)

    def text(self, x, base, text, px, rgb, bold=False, anchor="start", clip=None, scale=1) -> None:
        size = px * scale
        adv = CHAR_W * px / 12 * scale
        if anchor == "middle":
            x -= len(text) * adv / 2
        elif anchor == "end":
            x -= len(text) * adv
        top = int(round(base - 7 * size / UNIT))
        for n, ch in enumerate(text):
            gx = int(round(x + n * adv))
            if clip is not None and gx + 5 * size / UNIT > clip:
                break                              # truncate per glyph rather than spill out of the box
            if ch == " ":
                continue
            for dx, dy, a in _GLYPHS.get(ch, size):
                self.put(gx + dx, top + dy, rgb, a)
                if bold:
                    self.put(gx + dx + 1, top + dy, rgb, a)

    def stroke_poly(self, pts, th, rgb, dash=None) -> None:
        """Polyline of axis-aligned segments (others via Bresenham); `dash` = (on, off) in output px."""
        phase = 0.0
        for (ax, ay), (bx, by) in zip(pts, pts[1:]):
            phase = self._seg(ax, ay, bx, by, th, rgb, dash, phase)

    def _seg(self, ax, ay, bx, by, th, rgb, dash, phase) -> float:
        lo = th // 2
        if ax == bx or ay == by:
            horiz = ay == by
            a, b = (ax, bx) if horiz else (ay, by)
            s, e = min(a, b), max(a, b)
            on = [(s, e)] if not dash else _dash_runs(s, e, dash, phase if a <= b else 0.0)
            for p, q in on:
                if horiz:
                    self.rect(p - lo, ay - lo, q + th - lo, ay - lo + th, rgb)
                else:
                    self.rect(ax - lo, p - lo, ax - lo + th, q + th - lo, rgb)
            return (phase + (e - s)) % sum(dash) if dash else 0.0
        n = max(abs(bx - ax), abs(by - ay))
        step = math.hypot(bx - ax, by - ay) / n
        for i in range(n + 1):
            if dash and (phase + i * step) % sum(dash) >= dash[0]:
                continue
            x, y = ax + (bx - ax) * i / n, ay + (by - ay) * i / n
            self.rect(int(round(x)) - lo, int(round(y)) - lo, int(round(x)) - lo + th, int(round(y)) - lo + th, rgb)
        return (phase + n * step) % sum(dash) if dash else 0.0

    def dashed_rect(self, x0, y0, x1, y1, th, rgb, dash) -> None:
        self.stroke_poly([(x0, y0), (x1 - 1, y0)], th, rgb, dash)
        self.stroke_poly([(x1 - th, y0), (x1 - th, y1 - 1)], th, rgb, dash)
        self.stroke_poly([(x0, y1 - th), (x1 - 1, y1 - th)], th, rgb, dash)
        self.stroke_poly([(x0, y0), (x0, y1 - 1)], th, rgb, dash)

    def to_png(self) -> bytes:
        def chunk(tag: bytes, data: bytes) -> bytes:
            body = tag + data
            return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
        raw = b"".join(b"\x00" + bytes(r) for r in self.rows)    # filter type 0 on every row
        return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def _dash_runs(s: float, e: float, dash, phase: float):
    """'On' intervals of a dash pattern along [s, e], starting `phase` px into the pattern."""
    on, off = dash
    period = on + off
    pos, out = s, []
    while pos < e:
        t = (phase + pos - s) % period
        if t < on:
            q = min(e, pos + on - t)
            out.append((int(pos), int(q)))
            pos = q
        else:
            pos += period - t
    return out


def canvas_size(d: Diagram, marking: str = "") -> tuple:
    """Logical (scale 1) size of the picture: the diagram plus the marking strips, if any."""
    return d.width, d.height + (2 * BANNER_H if marking else 0)


def to_png(d: Diagram, scale: int = 2, marking: str = "", notes: list | None = None) -> bytes | None:
    """The diagram as PNG bytes at `scale` x its logical size; `marking` adds a banner strip top and bottom.
    None (with a note) when even 1x is over MAX_PIXELS."""
    lw, lh = canvas_size(d, marking)
    if lw * lh * scale * scale > MAX_PIXELS and scale > 1:
        scale = 1                                  # too big to render sharp: fall back to 1x
    if lw * lh > MAX_PIXELS:
        if notes is not None:
            notes.append(f"Diagram {d.title} is too large to draw as a picture ({lw}x{lh}); use the draw.io "
                         f"file or the HTML report.")
        return None
    oy = BANNER_H * scale if marking else 0
    c = _Canvas(lw * scale, lh * scale)

    def X(v):
        return int(round(v * scale))

    def Y(v):
        return int(round(v * scale)) + oy

    for s in d.shapes:
        if isinstance(s, Box):
            fill, stroke, ink = PALETTE.get(s.kind, PALETTE["instance"])
            x0, y0, x1, y1 = X(s.x), Y(s.y), X(s.x + s.w), Y(s.y + s.h)
            sw, r = max(1, int(round(1.2 * scale))), 5 * scale
            if s.style == "dashed":
                c.rrect(x0, y0, x1, y1, r, _hex(fill))
                c.dashed_rect(x0, y0, x1, y1, sw, _hex(stroke), (5 * scale, 3 * scale))
            else:
                c.rrect(x0, y0, x1, y1, r, _hex(stroke))
                c.rrect(x0 + sw, y0 + sw, x1 - sw, y1 - sw, max(0, r - sw), _hex(fill))
            if s.dot:
                c.disc(X(s.x + 12), Y(s.y + s.h / 2), 4 * scale, _hex(s.dot))
            if s.label:
                if s.align == "center":
                    lx, anchor = s.x + s.w / 2, "middle"
                else:
                    lx, anchor = s.x + (22 if s.dot else 8), "start"
                ly = s.y + (15 if (s.sublabel or (s.h > 30 and s.align != "center")) else s.h / 2 + 4)
                c.text(X(lx), Y(ly), s.label, 12, _hex(ink), s.bold, anchor, clip=x1 - sw, scale=scale)
            if s.sublabel:
                sc = TEXT_STYLE["sublabel"][0] if ink == "#16191f" else ink
                c.text(X(s.x + 8), Y(s.y + 29), s.sublabel, 11, _hex(sc), clip=x1 - sw, scale=scale)
        elif isinstance(s, Line):
            colour, dashed = LINE_STYLE.get(s.kind, ("#5f6b7a", False))
            pts = [(X(x), Y(y)) for x, y in s.points]
            c.stroke_poly(pts, max(1, int(round(1.8 * scale))), _hex(colour), (6 * scale, 4 * scale) if dashed else None)
            if s.label and s.label_at:
                c.text(X(s.label_at[0]), Y(s.label_at[1]), s.label, 11, _hex(colour), scale=scale)
        elif isinstance(s, Text):
            colour, size, bold = TEXT_STYLE.get(s.kind, TEXT_STYLE["note"])
            c.text(X(s.x), Y(s.y), s.text, size, _hex(colour), bold, s.anchor, scale=scale)
    if marking:
        from .xlsxutil import MARKING_PURPLE, MARKING_RED
        rgb = _hex(MARKING_PURPLE if marking == "CUI" else MARKING_RED)
        text = clean(marking)
        for top in (0, oy + d.height * scale):
            c.rect(0, top, c.w, top + oy, rgb)
            c.text(c.w / 2, top + 15 * scale, text, 12, (255, 255, 255), True, "middle", scale=scale)
    return c.to_png()
