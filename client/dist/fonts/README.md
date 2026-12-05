# fonts

The fonts the elements use by default, served with the browser client under `/auth/client/fonts/`. Each is the Latin subset of a variable font, weights 100 to 900, from Fontsource. Browsers download a font only when an element uses it, and never with `font: "system"`.

They aren't built from `src/`: they are copied as they are, and `npm run build` leaves them in place.

## Contents

| Name | What it holds |
|---|---|
| `geist.woff2` | Geist 5.3.0, for headlines |
| `inter.woff2` | Inter 5.3.0, for text |
| `geist-mono.woff2` | Geist Mono 5.3.0, for recovery codes and keys |
| `OFL-geist.txt`, `OFL-inter.txt`, `OFL-geist-mono.txt` | The SIL Open Font License 1.1 of each font |

## See also

- [Elements](../../src/elements/README.md)
