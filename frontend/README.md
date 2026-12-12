# KamStrike dashboard (source)

The web interface served by `kamstrike --web`. It is a React app, built once and committed to
`kamstrike/web/static/app/`, so people who install KamStrike never need Node. You only need this
folder to change the interface.

## Stack

| Piece | Use |
| --- | --- |
| [Vite](https://vite.dev) + React + TypeScript | build and app |
| [Tailwind CSS v4](https://tailwindcss.com) | styling; brand tokens in `src/index.css` |
| [shadcn/ui](https://ui.shadcn.com) | `src/components/ui/`: Button, Card, Badge, Table, Sheet, Tabs, Tooltip, Progress, Checkbox and friends, copied in and tuned to the brand |
| [React Bits](https://reactbits.dev) | `src/components/reactbits/`: Count Up, Decrypted Text, Spotlight Card, Shiny Text, adapted |
| [Recharts](https://recharts.org) | overview charts |
| [d3-geo](https://d3js.org/d3-geo) + [world-atlas](https://github.com/topojson/world-atlas) | world map, geometry bundled |
| Inter, JetBrains Mono via `@fontsource` | fonts, bundled |

## Work on it

```bash
cd frontend
npm install
python3 ../kamstrike.py --web          # API on :8787, in another terminal
npm run dev                            # UI on :5173, proxies /api to :8787
```

## Ship it

```bash
npm run build                          # type-checks, then writes ../kamstrike/web/static/app
```

Commit the rebuilt `kamstrike/web/static/app/` with your source change.

## Rules

- **Nothing off-host.** No CDN links, remote fonts or images. `tests/test_web.py` checks the built
  page and its CSS.
- **Severity colours are reserved** for severity (see `docs/brand.md`), and severity is always
  spelled out, never colour alone.
- **Motion is decoration.** It respects `prefers-reduced-motion` and the final value always lands,
  even when animation frames do not run.
