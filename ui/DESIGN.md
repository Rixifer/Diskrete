# Diskrete UI Design System & Quality Contract (`ui/DESIGN.md`)

> Enforceable visual, copy, layout, interaction, and review specification for the Diskrete frontend (`ui/`). Every UI change must satisfy this contract before review.

---

## §1 Aesthetic Identity & Palette

- **Surface Palette (Matte Gunmetal Charcoal)**:
  - `--bg: #181b20` (application canvas)
  - `--surface: #22262e` (primary cards, panels, modals)
  - `--surface-1: #262b34` (hover / subtle lift)
  - `--surface-2: #2c323d` (floating dock, popovers, secondary buttons)
  - `--surface-3: #353c49` (active hover control fill)
  - `--surface-inset: #15181d` (inputs, recessed metric tiles, inset boxes)
  - `--text: #eceff4`, `--muted: #98a0ad`
  - `--border: rgba(255, 255, 255, 0.07)`, `--border-strong: rgba(255, 255, 255, 0.14)`
  - **Prohibited**: Harsh pure-black `#000000` card backgrounds or washed-out blue-navy SaaS cards.
- **Selectable Accents & Semantic Color Discipline**:
  - 5 supported accents via `data-accent`: `cyan`, `emerald`, `violet`, `amber`, `rose` — each pairing `--accent`, `--accent-rgb`, `--accent-strong`, `--accent-soft`, and `--accent-glow`.
  - Reserve `--ok` (`#34d399`), `--warn` (`#fbbf24`), and `--danger` (`#f87171`) strictly for semantic state (VPN/route protection, active transfer, warnings, errors) — never decorative clutter.
- **Navigation Dock & Original Iconography**:
  - Desktop (`> 860px`): `68px` sleek left rail (`.dock-rail`) with top Diskrete 5-piece Assembling-Pieces capital-`D` monogram (`BrandLogo`) inside `.dock-brand-pill` (pieces arrive out-of-order like torrent swarm blocks and finish with a hash-verification sheen while smoothly revealing `iskrete` as `[D]iskrete` without overlapping `Downloads` or shifting table layout), hairline-separated vertical `.dock-nav` using unified circular buttons (`.dock-circle-btn` for Downloads and Settings), and bottom circular Sign Out control.
  - Mobile (`<= 860px`): Compact top dock bar with the seamless `[D]iskrete` lockup on the left and unified circular nav buttons grouped on the right without horizontal overflow.
  - Privacy Route & Network Setup entry lives solely in the privacy bar's matte route indicator button (`[data-testid="privacy-pill-btn"]`) with a right chevron and instant hover/focus explanation tooltip (never duplicated as a second shield tab in the nav rail, and never styled as an alarming red toggle for OS-level IPv6 advisories).
  - Use original inline SVGs: 5-piece Assembling-Pieces capital-`D` Diskrete monogram (`BrandLogo`), download-into-tray arrow for Downloads, checked/advisory shield for Privacy, and an unmistakable 8-tooth mechanical gear cog for Settings (never sun-like glyphs or copied third-party icons).

---

## §2 OLED-Safe Elevation, Shadows & Gradients

Chromium renders 8-bit sRGB compositing without hardware dithering. Against `#181b20`, wide dark shadows and shallow radial arcs quantize into visible concentric contour rings ("staircase banding") on OLED panels.

- **Banned**:
  - Wide single-layer dark blurs (`blur >= 20px` over `#181b20`, e.g. `0 24px 64px`) on cards/modals.
  - Shallow radial gradient arcs terminating inside dark card bounds.
  - `mix-blend-mode: soft-light` for dark-surface noise dithering (attenuates to `0` RGB delta on `#22262e`).
- **Required**:
  - **Dual-border + tight contact shadows** (`2px–10px` blur):
    - `--shadow-tile: 0 1px 2px rgba(0, 0, 0, 0.34), 0 3px 6px -2px rgba(0, 0, 0, 0.28);`
    - `--shadow-popover: 0 0 0 1px rgba(0, 0, 0, 0.45), 0 4px 10px -2px rgba(0, 0, 0, 0.52), inset 0 1px 0 rgba(255, 255, 255, 0.05);`
    - `--shadow-elevated: 0 0 0 1px rgba(0, 0, 0, 0.48), 0 2px 4px rgba(0, 0, 0, 0.42), 0 6px 10px -3px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.06);`
  - **Directional linear washes + top rim**: Use `--glow-surface-top`, `--glow-row-selected`, `--glow-row-selected-hover`, and vertical `180deg` `.privacy-pill` gradients (plus `inset 0 1px 0 rgba(var(--accent-rgb), 0.28)` on `.pair-intake-card`).
  - **Normal-blend monochrome micro-dither**: Apply `isolation: isolate` and `::before` with `--surface-dither` (offline `data:image/svg+xml` `feTurbulence` noise), `opacity: 0.024`, and `mix-blend-mode: normal`.

---

## §3 First-Time User Copy, Progressive Disclosure & Test-vs-UX Precedence

- **Plain English Only**: Write every label, subtitle, tooltip, and error for a regular desktop user. Never expose internal protocol or developer jargon (`ATYP=0x03`, `RFC 9110`, `Argon2id`, `ip netns`, `./tests/...sh`, `Rendered rows`, `pcs`, raw `#id`/hash/path sublines beneath torrent titles).
- **Progressive Disclosure**:
  - Hide `Server Paged` unless `totalCount > 100` (or already enabled).
  - Keep the `Tracker` (`[lock] Private` / `[globe] Public`) column opt-in under `Columns ▾` (`DEFAULT_HIDDEN_COMPACT_COLUMNS = ["tracker"]`).
  - Place `Copy Info Hash` and `Copy Save Folder` / `Show in Explorer` inside the row `⋯` menu and Inspector `Overview`, rather than crowding table rows.
  - Surface tracker privacy (`Private tracker` vs `Public torrent`) before download (`AddTorrentSheet`, `Choose Files to Download`) and in Inspector `Overview`, not as a permanent `PRIVATE` pill next to every row title.
- **Zero Duplicate Indicators**:
  - `Quarantined` and `Select files` replace generic `Completed` / `Paused` as the primary `State` pill (via `resolveDisplayState`) with descriptive `title` hover hints.
  - Use one unified `?` `HelpTip` (`help-tip-watchdog-summary`) at the end of the watchdog chip row to explain all active chips — never nest `?` triggers inside individual chips like `IPv6 Leak Risk`.
- **Casing**: Use title/sentence casing on row badges (`Private`, `Quarantined`, `Select files` — never shouting `PRIVATE`).
- **Test-vs-UX Precedence**: Existing Vitest copy or `data-testid` assertions are **NOT** UX requirements. Whenever an element is developer noise, redundant, or violates this spec, remove or refine it in the UI and update the corresponding Vitest assertion cleanly.

---

## §4 Layout, Typography & Grid Symmetry Invariants

- **Default Density**: `compact` (multi-column virtualized table) is the default workspace layout.
- **Uniform Left Alignment (Compact Table)**:
  - All Compact column headers and cells (`Name`, `Tracker`, `State`, `Progress`, `Size`, `Speed`, `ETA`, `Peers`, `Actions`) are left-aligned (`justifyContent` is never `center` or `flex-end` on headers).
  - Header `[role="columnheader"]` `x` and width must match first-row `[role="gridcell"]` `x` and width within `<= 1.5px`.
- **Single Font Family on Metric Baselines**:
  - Use `--font-sans` with `font-variant-numeric: tabular-nums` across aligned metric lines (`.comfortable-metrics-line`, `.mobile-card-metrics`, Compact table cells). Never mix `--font-mono` and `--font-sans` on one horizontal baseline.
  - Reserve `--font-mono` for standalone hashes, SPKI fingerprints, and file paths.
- **Vertical Centerline Symmetry**:
  - Sibling controls/values in `.transport-status-line` (`Remote | ● Live`), `.comfortable-metrics-line`, `.mobile-card-metrics`, and `.file-preview-row` must share a vertical `centerY` within `<= 2px`.
  - Separate `Remote` and `Live` with a crisp `1px` `.status-divider`, never a middle `·` dot next to the live status dot.
- **Zero Overflow & Zero Clipping**:
  - `document.documentElement.scrollWidth <= window.innerWidth + 1` across `1440×900`, `1280×800`, `1024×768`, and `390×844` (even with 180-char unbroken filenames).
  - Zero clipped units (`GiB`, `MiB/s`), Inspector tabs (`Pieces`), Settings tabs, or mobile filter pills (`scrollWidth <= clientWidth + 1`).
  - SHA-256 SPKI fingerprints wrap strictly at `:` byte boundaries (`.spki-fp-wrap` / `.spki-byte`).
- **Symmetric Banners & File Preview Grids**:
  - Alert banners (`.danger-banner`, `.error-banner`, `.warn-banner`, `.success-banner`) use uniform `1px` borders with `10px` radius — never thick `border-left` rules on rounded corners.
  - `Choose Files to Download` uses an equal `1fr / 1fr` preset button grid (`Select Safe Only`, `Select All`) and fixed size/badge rails.

---

## §5 Interactions, Click Feedback & Controls

- **Universal Click Feedback**: Every state-changing button must provide immediate tactile `:active` press feedback plus a visible confirmation: either a floating toast (`[data-testid="app-toast"]`) or an inline confirmation state (`Applied ✓` / `Already set ✓`).
- **Zero-Shift Toggles**: State toggles in table rows (`Pause` ↔ `Resume`) must keep identical rendered width and `x` coordinate (`<= 0.5px` delta) so adjacent pixels never jump.
- **Custom Dark Popovers**: Use custom matte dark popovers (`--surface-2`, `--shadow-popover`) for toolbar dropdowns (`Sort`, `Columns ▾`, row `⋯` menu) with outside-click, `Escape`, and scroll dismissal plus viewport-edge / upward-flip containment (`.is-upward`). Remaining native `<select>` elements must set `color-scheme: dark` and dark `<option>` styling.

---

## §6 Evidence-Gated, Zero-Quota Review Protocol

- **No Flaw Quota**: Never instruct a reviewer to "find N flaws." **`PASS — 0 defects`** is a valid and preferred outcome when all automated checks and screenshots are clean.
- **Strict Evidence Requirement**: Every reported defect **MUST** cite either:
  1. A failed programmatic check from `ui/.audit-artifacts/report.json` (exact check `id`, selector, and measured values), **OR**
  2. A specific violated rule in `ui/DESIGN.md` (exact `§` section) + exact screenshot filename in `ui/.audit-artifacts/` + the visible element/region.
- **No Invented Nitpicks**: Never fabricate flaws to satisfy a review step. Separate objective **`Defects`** (must fix before user handoff) from **`Optional Ideas`** (subjective suggestions only; never auto-apply, and omit if none are genuinely high-impact).
- **Direct Screenshot Inspection**: Always inspect the captured PNGs of the actual edited screens in `ui/.audit-artifacts/` directly using `read_file`. Never rely solely on a browser worker's summary or a restored default screen.

---

## §7 Security & CSP Hard Gates

- Preserve zero external URLs, zero CDNs, zero Google Fonts, zero `eval`, zero `new Function`, and zero `dangerouslySetInnerHTML`.
- `pnpm --dir ui check` (`tsc --noEmit`, `oxlint`, `verify-policy.mjs`, Vitest, `vite build`, `verify-dist.mjs`) must pass cleanly after every final edit.
