# Brand

## Name

*Baliza* is Portuguese and Spanish for a marker that shows a limit: the striped ranging rod in surveying, or the buoy at the edge of a channel. *Balizar* is to set limits. The tool does the same for AWS access.

Say "bah-LEE-zah". Write it in lowercase, also at the start of a sentence.

Rejected: *cloudops* (a category, not a name), *ambit* (taken on every registry checked), *luneta* (an existing command-line tool), *remit* (reads as payments).

## Mark

A ranging rod planted in the ground. Two of its bands leave the rod and close into the bowl of a *b*: a marker that encloses an area.

| File | Use |
| --- | --- |
| `assets/wordmark.svg`, `wordmark-on-dark.svg` | First choice |
| `assets/mark.svg`, `mark-on-dark.svg` | Where the name is already present |
| `assets/mark-mono.svg` | One colour, inherits the text colour |
| `assets/icon.svg`, `icon-180.png`, `icon-512.png` | Avatars and favicons |
| `site/social.png` | Link previews |

Keep one band height of clear space. Smallest sizes: 16 px for the icon, 80 px wide for the wordmark. Do not recolour the bands, add effects or set the name in a font. `scripts/brand.py` generates the SVG files from an 8-unit grid.

## Colour

| Name | Hex | Role |
| --- | --- | --- |
| Vermilion | `#D93A1C` | Rod bands and marks. Not for body text: 4.2:1 on chalk |
| Ink | `#15211C` | Text, and the dark background |
| Chalk | `#F3F6F2` | Light background, and text on ink |

## Type

[Barlow](https://github.com/jpt/barlow) 600 for headings and 400 for text. [IBM Plex Mono](https://github.com/IBM/plex) for commands, fields and values. Always set flags in mono, because Barlow joins `--` into one dash. Both are under the SIL Open Font License, with copies in `site/fonts`.

## Voice

State the scope, then the fact. Say what is missing before anyone asks. No superlatives and no savings that were not measured.

Tagline: **Read AWS inside the limits you set.**
