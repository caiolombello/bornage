#!/usr/bin/env python3
"""Generate every logo file from one 8-unit grid. No fonts involved."""
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "assets"
VERMILION, INK, CHALK = "#D93A1C", "#15211C", "#F3F6F2"


def mark(x, band, ink):
    """A ranging rod planted in the ground. Two of its bands leave the rod and
    close into the bowl of a b, which is the bounded area."""
    red = "".join(f"M{x} {y}h12v8h-12z" for y in (4, 20, 36)) + f"M{x} 52h12l-6 8z"
    # The dark shape runs under the red bands, so no seam shows at odd scales.
    return (f'<path fill="{ink}" fill-rule="evenodd" d="M{x} 4.5h12v23.5h12a12 12 0 0 1 0 24h-24zM{x + 12} 36v8h12a4 4 0 0 0 0-8z"/>'
            f'<path fill="{band}" d="{red}"/>')


def word(ink, band):
    def a(x):
        return f"M{x + 28} 28h-16a12 12 0 0 0 0 24h16zM{x + 18} 36v8h-6a4 4 0 0 1 0-8z"
    d = a(44) + "M80 4h10v48h-10z" + "M98 28h10v24h-10z" + "M116 28h25v8l-12 8h12v8h-25v-8l12-8h-12z" + a(149)
    return mark(0, band, ink) + f'<path fill="{ink}" fill-rule="evenodd" d="{d}"/><path fill="{band}" d="M98 12h10v8h-10z"/>'


def svg(box, body, label="baliza"):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{box}" role="img" aria-label="{label}"><title>{label}</title>{body}</svg>\n'


FILES = {
    "mark.svg": svg("0 0 64 64", mark(14, VERMILION, INK)),
    "mark-on-dark.svg": svg("0 0 64 64", mark(14, VERMILION, CHALK)),
    "mark-mono.svg": svg("0 0 64 64", f'<path fill="currentColor" fill-rule="evenodd" d="M14 4h12v7h-12zM14 13h12v6h-12zM14 21h12v6h-12zM14 29h23.5a11.5 11.5 0 0 1 0 23h-23.5v-7h23.5a4.5 4.5 0 0 0 0-9h-23.5zM14 38h12v5h-12zM14 54h12l-6 7z"/>'),
    "wordmark.svg": svg("0 0 177 64", word(INK, VERMILION)),
    "wordmark-on-dark.svg": svg("0 0 177 64", word(CHALK, VERMILION)),
    "icon.svg": svg("0 0 64 64", f'<rect width="64" height="64" rx="12" fill="{INK}"/><g transform="translate(1.6 1.6) scale(.95)">{mark(14, VERMILION, CHALK)}</g>'),
}

if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for name, data in FILES.items():
        (OUT / name).write_text(data)
        print(name)
