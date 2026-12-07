# Design: Outpost Wiki

The locked design system for Outpost (`outpost.dearanayji.rocks`). Every frontend and wiki UI component reads this contract first.

## System
- **Genre:** `modern-minimal`
- **Shape of the first page:** `Feature Ledger` with `Field hero` + 3-column documentation reader
- **Theme:** `Cobalt` (Hallmark dealt `1/3`, seed `outpost-zero-trust-mcp-security-15b6·bc364aef·2026-12-07·r0`)
- **Axes:** `light/grotesk-sans/cool` (Light-first `Cobalt Paper`) with paired `[data-theme="dark"]` `Cobalt Graphite` mode · **posture:** `restrained`

## Tokens
`site/src/styles/tokens.css` is the source of truth. Key semantic roles:

```css
:root {
  color-scheme: light;
  --color-paper: oklch(98.6% 0.005 250);
  --color-paper-2: oklch(96.2% 0.008 252);
  --color-paper-3: oklch(93% 0.011 252);
  --color-ink: oklch(21% 0.028 262);
  --color-ink-2: oklch(36% 0.022 260);
  --color-muted: oklch(50% 0.018 258);
  --color-rule: oklch(90% 0.009 252);
  --color-rule-2: oklch(83% 0.012 252);
  --color-graphite: oklch(21% 0.024 262);
  --color-graphite-2: oklch(26.5% 0.026 262);
  --color-graphite-ink: oklch(93% 0.010 250);
  --color-graphite-muted: oklch(69% 0.022 256);
  --color-accent: oklch(52% 0.19 258);
  --color-accent-2: oklch(76% 0.13 254);
  --color-accent-wash: oklch(95% 0.028 256);
  --color-accent-ink: oklch(98.6% 0.005 250);
  --color-focus: oklch(52% 0.19 258);
  --color-error: oklch(52% 0.19 27);
  --color-warn: oklch(58% 0.15 70);
  --color-success: oklch(50% 0.12 150);
  --font-display: "Familjen Grotesk", system-ui, sans-serif;
  --font-body: "IBM Plex Sans", system-ui, sans-serif;
  --font-outlier: "JetBrains Mono", ui-monospace, monospace;
  --radius-card: 8px;
  --radius-input: 6px;
  --cut: 8px;
  --cut-l: 16px;
  --rule-hair: 1px;
  --shadow-card: 0 1px 2px oklch(21% 0.028 262 / 0.06);
}
```

## Typography
- **Display & Headings:** `Familjen Grotesk` (`500` / `600`), `-0.028em` tracking, sentence case, tabular numerals.
- **Body Prose:** `IBM Plex Sans` (`400` / `500`), `16px` base, `1.6` line-height, `65ch–72ch` prose measure.
- **Labels, Table Heads & Nav Links:** `Familjen Grotesk` `500`, sentence case, untracked (never uppercase tracked eyebrows or mono costume labels).
- **Code, CLI, JSON-RPC Codes & ASCII Field:** `JetBrains Mono` (`400` / `500`) strictly on Graphite surfaces (`--color-graphite`), cut command chips, or inline code.

## Surfaces & Controls
- **1px Hairline Rules:** Every surface and ledger row is separated by `1px solid var(--color-rule)` instead of heavy drop shadows or nested cards.
- **Opposite-Corner Cut Panels:** `.cut` uses `border-radius: var(--cut-l) 4px` with `@supports (corner-shape: bevel) { corner-shape: bevel round bevel round; }` and `8px`/`6px` fallbacks.
- **Keycap Buttons:** Tactile 3px bottom edge (`--shadow-key` / `--shadow-key-accent`) that lifts `1px` on hover and sinks `3px` on press; primary action uses `--color-accent`.
- **Semantic Status:** Used strictly for real firewall states (`ALLOW` green, `SUSPEND` amber, `DENY`/`QUARANTINE` crimson) with text + icon, never decorative status dots.

## Motion & Accessibility
- **ASCII Field & Hairline Emblem:** 30fps canvas field with pointer lens and pointer-reactive `outpost-gate` Hairline figure; both pause offscreen and settle immediately under `prefers-reduced-motion: reduce`.
- **Floor:** Zero literal colors outside `tokens.css`, zero purple/cyan gradients, zero nested cards, zero emoji icons, `overflow-x: clip` on `html` & `body`, instant `:focus-visible`, full content visibility with JS disabled.

## Exports
`site/src/styles/tokens.css`, `site/src/styles/base.css`, and `site/src/styles/wiki.css`.
