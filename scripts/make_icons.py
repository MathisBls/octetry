"""Draws the logo without background, for light, dark and unknown backgrounds, then the
application icons.

The fine ring turns to mud below 64 pixels, so the small icons use a bolder drawing. Needs Node
(for `tauri icon`). Run from the repository root.
"""

import math
import pathlib
import shutil
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "apps" / "desktop"
ASSETS = ROOT / "assets"
ICONS = APP / "src-tauri" / "icons"
CENTER = 512
# From the top, counterclockwise: the eighth bit is the one that is set.
Palette = tuple[str, str]
LOGOS: dict[str, tuple[Palette, Palette]] = {
    # Name: first and last gray, then the two ends of the green.
    "logo-on-dark": (("#f3f4f7", "#5b6573"), ("#4fd8c4", "#93ebae")),
    "logo-on-light": (("#12161d", "#a3abb7"), ("#0d9e8a", "#2fb873")),
    "logo": (("#565f6d", "#a1a9b5"), ("#0fae93", "#35c786")),
}


def grays(first: str, last: str) -> list[str]:
    ends = [[int(color[i : i + 2], 16) for i in (1, 3, 5)] for color in (first, last)]
    return ["#" + "".join(f"{round(a + (b - a) * step / 6):02x}" for a, b in zip(*ends)) for step in range(7)]


def segment(i: int, inner: float, outer: float, half: float) -> str:
    middle = -90 - 45 * i
    # A narrower angle outside keeps the gaps parallel.
    corners = [
        (CENTER + r * math.cos(math.radians(a)), CENTER + r * math.sin(math.radians(a)))
        for r, a in (
            (outer, middle - half),
            (outer, middle + half),
            (inner, middle + half * 0.82),
            (inner, middle - half * 0.82),
        )
    ]
    p = [f"{x:.1f} {y:.1f}" for x, y in corners]
    return f"M{p[0]}A{outer:g} {outer:g} 0 0 1 {p[1]}L{p[2]}A{inner:g} {inner:g} 0 0 0 {p[3]}Z"


def draw(name: str, bold: bool = False) -> str:
    (first, last), (start, end) = LOGOS[name]
    inner, outer, half, rounding, margin = (196, 264, 15.5, 44, 288) if bold else (193, 252, 13.8, 56, 284)
    fills = [*grays(first, last), "url(#bit)"]
    paths = [
        f'    <path fill="{fill}" stroke="{fill}" d="{segment(i, inner, outer, half)}"/>' for i, fill in enumerate(fills)
    ]
    low, size = CENTER - margin, 2 * margin
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{low} {low} {size} {size}" role="img" aria-label="octetry">',
            "  <title>octetry</title>",
            '  <linearGradient id="bit" gradientUnits="userSpaceOnUse" x1="640" y1="390" x2="790" y2="270">',
            f'    <stop stop-color="{start}"/>',
            f'    <stop offset="1" stop-color="{end}"/>',
            "  </linearGradient>",
            f'  <g stroke-width="{rounding}" stroke-linejoin="round">',
            *paths,
            "  </g>",
            "</svg>",
            "",
        ]
    )


def render(svg: pathlib.Path, target: pathlib.Path) -> None:
    npx = shutil.which("npx")
    assert npx, "Node is required"
    subprocess.run([npx, "tauri", "icon", str(svg), "-o", str(target)], cwd=APP, check=True, capture_output=True)


def entries(ico: pathlib.Path) -> dict[int, tuple[bytes, bytes]]:
    """Size in pixels -> directory entry without its offset, image."""
    data = ico.read_bytes()
    found = {}
    for i in range(struct.unpack_from("<H", data, 4)[0]):
        entry = data[6 + 16 * i : 22 + 16 * i]
        size, offset = struct.unpack_from("<II", entry, 8)
        found[entry[0] or 256] = (entry[:12], data[offset : offset + size])
    return found


def main() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        folder = pathlib.Path(temporary)
        for name in LOGOS:
            source = ASSETS / f"{name}.svg"
            source.write_text(draw(name), encoding="utf-8", newline="\n")
            render(source, folder / name)
            shutil.copy(folder / name / "icon.png", ASSETS / f"{name}.png")
        bold = folder / "bold.svg"
        bold.write_text(draw("logo", bold=True), encoding="utf-8")
        full, small = folder / "logo", folder / "small"
        render(bold, small)
        for image in full.iterdir():
            if image.is_file():
                shutil.copy(image, ICONS / image.name)
        for name in ("32x32.png", "64x64.png", "Square30x30Logo.png", "Square44x44Logo.png", "StoreLogo.png"):
            shutil.copy(small / name, ICONS / name)
        shutil.copy(ASSETS / "logo.svg", APP / "icon.svg")
        images = {**entries(small / "icon.ico"), 256: entries(full / "icon.ico")[256]}
        # Tauri gives the first image to the window: 48 pixels suits the taskbar at any scale.
        order = sorted(images, key=lambda size: (size != 48, size))
        offset = 6 + 16 * len(order)
        head, body = struct.pack("<HHH", 0, 1, len(order)), b""
        for size in order:
            entry, image = images[size]
            head += entry + struct.pack("<I", offset + len(body))
            body += image
        (ICONS / "icon.ico").write_bytes(head + body)


if __name__ == "__main__":
    main()
