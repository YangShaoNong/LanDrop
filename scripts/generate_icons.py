"""Generate crisp app icons for macOS (.icns) and Windows (.ico) using Pillow."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"


def draw_icon(size: int = 1024) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded squircle background with soft blue gradient approximation
    pad = int(size * 0.08)
    radius = int(size * 0.22)
    mask = Image.new("L", (size, size), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.rounded_rectangle([pad, pad, size - pad, size - pad], radius=radius, fill=255)

    grad = Image.new("RGBA", (size, size))
    for y in range(size):
        t = y / (size - 1)
        r = int(47 * (1 - t) + 29 * t)
        g = int(130 * (1 - t) + 78 * t)
        b = int(255 * (1 - t) + 216 * t)
        ImageDraw.Draw(grad).line([(0, y), (size, y)], fill=(r, g, b, 255))

    img.paste(grad, (0, 0), mask)

    # Subtle glossy highlight at top
    hl = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    hl_draw = ImageDraw.Draw(hl)
    hl_draw.ellipse(
        [int(size * 0.12), int(-size * 0.20), int(size * 0.88), int(size * 0.42)],
        fill=(255, 255, 255, 42),
    )
    img = Image.alpha_composite(img, Image.composite(hl, Image.new("RGBA", (size, size), (0, 0, 0, 0)), mask))

    # Draw two crisp opposing transfer arrows (Flix-inspired minimalist mark)
    d = ImageDraw.Draw(img)
    stroke = max(1, int(size * 0.068))
    white = (255, 255, 255, 255)
    soft_white = (224, 240, 255, 245)

    # Top arrow (pointing right)
    y1 = int(size * 0.39)
    x_left = int(size * 0.25)
    x_right = int(size * 0.74)
    head = int(size * 0.11)
    d.line([(x_left, y1), (x_right, y1)], fill=white, width=stroke)
    d.polygon([
        (x_right + int(stroke * 0.45), y1),
        (x_right - head, y1 - head),
        (x_right - head, y1 + head),
    ], fill=white)
    # Round left cap
    r_cap = stroke // 2
    d.ellipse([x_left - r_cap, y1 - r_cap, x_left + r_cap, y1 + r_cap], fill=white)

    # Bottom arrow (pointing left)
    y2 = int(size * 0.62)
    d.line([(x_left + int(size * 0.02), y2), (x_right, y2)], fill=soft_white, width=stroke)
    d.polygon([
        (x_left - int(stroke * 0.35), y2),
        (x_left + head, y2 - head),
        (x_left + head, y2 + head),
    ], fill=soft_white)
    d.ellipse([x_right - r_cap, y2 - r_cap, x_right + r_cap, y2 + r_cap], fill=soft_white)

    return img


def main() -> int:
    ASSETS.mkdir(parents=True, exist_ok=True)
    icon_1024 = draw_icon(1024)
    png_path = ASSETS / "landrop_1024.png"
    icon_1024.save(png_path)

    # Windows .ico (multi-size)
    ico_path = ASSETS / "landrop.ico"
    icon_1024.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    # macOS .icns via iconutil
    if sys.platform == "darwin":
        iconset = ASSETS / "LanDrop.iconset"
        iconset.mkdir(parents=True, exist_ok=True)
        for s in (16, 32, 128, 256, 512):
            icon_1024.resize((s, s), Image.Resampling.LANCZOS).save(iconset / f"icon_{s}x{s}.png")
            s2 = s * 2
            icon_1024.resize((s2, s2), Image.Resampling.LANCZOS).save(iconset / f"icon_{s}x{s}@2x.png")
        icns_path = ASSETS / "LanDrop.icns"
        subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(icns_path)], check=True)
        print(f"Generated: {icns_path}")

    print(f"Generated: {png_path}")
    print(f"Generated: {ico_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
