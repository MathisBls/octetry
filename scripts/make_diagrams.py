"""Draws the README diagrams, for light and dark backgrounds. Run from the repository root."""

import pathlib

IMAGES = pathlib.Path(__file__).resolve().parent.parent / "docs" / "images"
FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
THEMES = {
    "light": {
        "page": "#ffffff", "box": "#f4f6f8", "line": "#cfd5dc", "ink": "#1b1f24", "soft": "#5b6470",
        "accent": "#0d8a72", "tint": "#e3f4ef", "hues": ["#2a78d6", "#7a4fd0", "#b8611a", "#0d8a72"],
    },
    "dark": {
        "page": "#161a1f", "box": "#20262d", "line": "#3b444f", "ink": "#eef0f3", "soft": "#a9b1bc",
        "accent": "#3fcfa8", "tint": "#17342d", "hues": ["#5fa3f0", "#a98bf0", "#e39a55", "#3fcfa8"],
    },
}


def text(x: float, y: float, content: str, size: int, fill: str, weight: int = 400, anchor: str = "start") -> str:
    return (
        f'  <text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
        f'text-anchor="{anchor}">{content}</text>'
    )


def page(width: int, height: int, label: str, theme: dict, body: list[str]) -> str:
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
            f'aria-label="{label}" font-family="{FONT}">',
            f'  <rect width="{width}" height="{height}" rx="14" fill="{theme["page"]}"/>',
            *body,
            "</svg>",
            "",
        ]
    )


def flow(theme: dict) -> str:
    def box(x: int, y: int, title: str, detail: str, accent: bool = False) -> list[str]:
        fill, line = (theme["tint"], theme["accent"]) if accent else (theme["box"], theme["line"])
        return [
            f'  <rect x="{x}" y="{y}" width="200" height="76" rx="12" fill="{fill}" stroke="{line}" stroke-width="1.5"/>',
            text(x + 100, y + 33, title, 17, theme["ink"], 650, "middle"),
            text(x + 100, y + 56, detail, 14, theme["soft"], 400, "middle"),
        ]

    arrow = f'fill="none" stroke="{theme["soft"]}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"'
    paths = [
        "M228 128H262M255 121l7 7l-7 7",
        "M472 128H486V68H506M499 61l7 7l-7 7M486 128V188H506M499 181l7 7l-7 7",
        "M716 68H730V128H750M743 121l7 7l-7 7M716 188H730V128",
    ]
    return page(
        980,
        256,
        "From a file or a network card, packets are opened layer by layer, indexed, grouped into conversations, then shown",
        theme,
        [
            *box(24, 90, "File or network card", "raw bytes"),
            *box(268, 90, "Open the layers", "Ethernet, IP, TCP, DNS…"),
            *box(512, 30, "Small index", "kept in memory"),
            *box(512, 150, "Conversations", "put back in order"),
            *box(756, 90, "What you read", "plain sentences", accent=True),
            *(f'  <path d="{path}" {arrow}/>' for path in paths),
        ],
    )


def envelopes(theme: dict) -> str:
    layers = [
        ("Ethernet", "Which device on the local network?", "To the router"),
        ("IP", "Which computer in the world?", "To 1.1.1.1"),
        ("UDP", "Which program on that computer?", "To port 53, the DNS service"),
        ("DNS", "What does it say?", "Where is www.example.com?"),
    ]
    body = []
    for i, (name, question, answer) in enumerate(layers):
        x, y, hue = 24 + i * 30, 24 + i * 72, theme["hues"][i]
        width, height = 980 - 2 * x, 342 - i * 90
        body += [
            f'  <rect x="{x}" y="{y}" width="{width}" height="{height}" rx="14" '
            f'fill="{theme["box"] if i % 2 == 0 else theme["page"]}" stroke="{hue}" stroke-width="2"/>',
            text(x + 24, y + 43, name, 20, hue, 700),
            text(230, y + 43, question, 17, theme["ink"], 600),
            text(980 - x - 24, y + 43, answer, 16, theme["soft"], 400, "end"),
        ]
    return page(
        980, 390, "Packet 8 as nested envelopes: Ethernet contains IP, which contains UDP, which contains a DNS question", theme, body
    )


def main() -> None:
    for name, theme in THEMES.items():
        for diagram in (flow, envelopes):
            (IMAGES / f"{diagram.__name__}-{name}.svg").write_text(diagram(theme), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
