# Design: Outpost Wiki

The design contract for Outpost (`outpost.dearanayji.rocks`). Every stylesheet, layout, and component in `site/` adheres to this system.

## Core Principle: Three Tones Only

Every screen in both light and dark modes uses **strictly three tones**: two base colors (background surface and foreground ink) and a third accent color. All secondary surfaces, hairlines, muted text, code frames, callouts, badges, and diagrams are derived strictly via `color-mix()` blends of these three tokens—no extra hues, decorative gradients, or multi-color status palettes.

### Light Mode (`:root`)
- **Base 1 (`--tone-bg`):** `#FAFAFA` (clean alabaster surface)
- **Base 2 (`--tone-fg`):** `#121417` (deep carbon ink)
- **Accent (`--tone-accent`):** `#2563EB` (crisp cobalt)

### Dark Mode (`:root[data-theme="dark"]`)
- **Base 1 (`--tone-bg`):** `#0D0F12` (deep obsidian surface)
- **Base 2 (`--tone-fg`):** `#F2F4F7` (crisp mist ink)
- **Accent (`--tone-accent`):** `#5B8DEF` (luminous cobalt)

## Typography
- **UI & Prose (`--font-sans`):** `Inter`, system-ui, sans-serif (`400`, `500`, `600`, `700`), `16px` base, `1.65` prose line-height, `68ch` measure, tight negative tracking on display headings (`-0.025em`).
- **Code & Technical Identifiers (`--font-mono`):** `JetBrains Mono`, ui-monospace, monospace (`400`, `500`), used for CLI commands, JSON-RPC codes, configuration keys, and code blocks.

## Layout & Surfaces
- **Header:** Compact sticky top bar (`56px`) with wordmark, primary section links, `Ctrl K` search trigger, theme switcher, and GitHub link.
- **Home Page:** Crisp docs-first hero with quickstart command and architecture stack summary, followed by a categorized documentation grid and pipeline overview.
- **Documentation Reader:** Three-column desktop shell (`240px` left sidebar, fluid `68ch` article column, `220px` sticky table of contents) collapsing cleanly on tablet/mobile with a slide-over drawer.
- **Hairline Borders:** `1px solid var(--border)` separation with subtle `8px`/`10px` radii and zero heavy shadows or bevel gimmicks.
- **Accessibility:** Instant `:focus-visible` accent rings, full keyboard navigation for search (`Ctrl K` / `/`, arrow keys, `Esc`), semantic HTML landmarks, and `prefers-reduced-motion` support.
