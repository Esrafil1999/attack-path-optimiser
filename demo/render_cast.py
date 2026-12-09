#!/usr/bin/env python3
"""Render an asciinema .cast file to an MP4 (1280x720) with pyte + Pillow.

The terminal output of this tool is plain text (no ANSI colours), so
the renderer uses one foreground colour on a dark background, with
bold text rendered brighter. Frames are sampled at 10 fps; unchanged
frames reuse the previous PNG.

Usage:
    python3 demo/render_cast.py demo/attack-path-optimiser-v05-final-demo.cast \
        demo/attack-path-optimiser-v05-final-demo.mp4

Requires: pyte, Pillow, ffmpeg.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

FPS = 10
WIDTH, HEIGHT = 1280, 720
BG = (12, 12, 12)
FG = (224, 224, 224)
FG_BOLD = (255, 255, 255)
FG_DIM = (160, 160, 160)
FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_BOLD_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

# pyte colour names -> RGB (standard 16-colour terminal palette).
PALETTE = {
    "black": (0, 0, 0), "red": (205, 49, 49), "green": (13, 188, 121),
    "brown": (229, 229, 16), "blue": (36, 114, 200), "magenta": (188, 63, 188),
    "cyan": (17, 168, 205), "white": (229, 229, 229),
    "brightblack": (102, 102, 102), "brightred": (241, 76, 76),
    "brightgreen": (35, 209, 139), "brightbrown": (245, 245, 67),
    "brightblue": (59, 142, 234), "brightmagenta": (214, 112, 214),
    "brightcyan": (41, 184, 219), "brightwhite": (255, 255, 255),
    "default": FG,
}


def _colour(name: str, default):
    return PALETTE.get(name, default)


def render_frame(screen: pyte.Screen, font, font_bold, cols: int, rows: int,
                 char_w: int, char_h: int) -> Image.Image:
    """Draw one pyte screen onto a Pillow image (exact terminal size)."""
    img = Image.new("RGB", (cols * char_w, rows * char_h), BG)
    draw = ImageDraw.Draw(img)
    for y in range(rows):
        line = screen.buffer.get(y, {})
        for x in range(cols):
            cell = line.get(x)
            if cell is None:
                continue
            ch = cell.data
            if ch == " ":
                continue
            fg = _colour(cell.fg, FG_BOLD if cell.bold else FG)
            fnt = font_bold if cell.bold else font
            draw.text((x * char_w, y * char_h), ch, font=fnt, fill=fg)
    return img


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    cast_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
    events = []
    header = None
    with open(cast_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if header is None:
                header = rec
                continue
            events.append(rec)
    cols = header.get("width", 120)
    rows = header.get("height", 34)
    if not events:
        print("cast has no events — nothing to render.", file=sys.stderr)
        return 2
    duration = events[-1][0]
    print(f"cast: {cols}x{rows}, {len(events)} events, {duration:.1f}s")

    # Font size: fit the terminal grid into 1280x720 with margin.
    font_size = 16
    font = ImageFont.truetype(FONT_PATH, font_size)
    font_bold = ImageFont.truetype(FONT_BOLD_PATH, font_size)
    char_w = int(font.getbbox("M")[2]) or 10
    char_h = int(font.getbbox("Mg")[3]) or 19
    print(f"char cell: {char_w}x{char_h} -> "
          f"{cols * char_w}x{rows * char_h}")

    tmpdir = Path(tempfile.mkdtemp(prefix="apo-frames-"))
    try:
        screen = pyte.Screen(cols, rows)
        stream = pyte.Stream(screen)
        n_frames = int(duration * FPS) + 1
        prev_text = None
        prev_file = None
        ev_idx = 0
        for i in range(n_frames):
            t = i / FPS
            while ev_idx < len(events) and events[ev_idx][0] <= t:
                _t, _type, data = events[ev_idx]
                if _type == "o":
                    stream.feed(data)
                ev_idx += 1
            text = "\n".join("".join(
                screen.buffer.get(y, {}).get(x, pyte.screens.Char(" ")).data
                for x in range(cols)) for y in range(rows))
            frame_path = tmpdir / f"frame_{i:04d}.png"
            if text == prev_text and prev_file is not None:
                shutil.copy(prev_file, frame_path)
            else:
                img = render_frame(screen, font, font_bold, cols, rows,
                                   char_w, char_h)
                img.save(frame_path)
                prev_text = text
                prev_file = frame_path
            if i % 100 == 0:
                print(f"  frame {i}/{n_frames}")
        print(f"rendered {n_frames} frames to {tmpdir}")
        cmd = ["ffmpeg", "-y", "-framerate", str(FPS),
               "-i", str(tmpdir / "frame_%04d.png"),
               "-vf", f"scale={WIDTH}:{HEIGHT}:force_original_aspect_ratio=decrease,"
                      f"pad={WIDTH}:{HEIGHT}:(ow-iw)/2:(oh-ih)/2",
               "-c:v", "libx264", "-pix_fmt", "yuv420p",
               "-movflags", "+faststart", str(out_path)]
        print("running:", " ".join(cmd))
        subprocess.run(cmd, check=True)
        print(f"wrote {out_path} ({out_path.stat().st_size} bytes)")
        return 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
