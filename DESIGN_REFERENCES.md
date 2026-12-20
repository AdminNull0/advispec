# Design References — AdviSpec Workbench

## Locked Visual Direction
**Swiss Metrology — Warm Stone & Graphite with Signal Vermilion Accent**

A calibration-instrument interface inspired by Swiss technical specifications and hardware analyzers: quiet warm-stone ground, crisp hairline `1px` rules, `tabular-nums` alignment, tight `2px`/`4px` corners, zero blurred drop shadows, and a single high-contrast vermilion accent reserved strictly for active focus, primary execution actions, and critical diagnostic markers.

## Three Real Gallery References
1. **Linear / Swiss Technical Docs (`Dark Mode Design` / `SaaS Landing Page` pattern):** Persistent left rail (`240px` desktop, responsive top strip `<920px`), `⌘K` Command Palette trigger with keyboard-first navigation, crisp `1px` divided KPI strips, and monospace JSON Pointer readouts.
2. **Siiimple — Editorial Minimalist Utility Tools:** Warm off-white paper canvas (`oklch(0.975 0.006 85)`), generous negative space around the structured Decision Card, zero decorative gradients or glassmorphism, and restrained two-tone typography.
3. **Refero — Enterprise Security Inspection Consoles:** Decision-first layout (Verdict banner + KPI summary + structured Diagnostics table BEFORE collapsed raw JSON disclosure), blameless error reporting with exact line/column pointers, and copyable CLI reproduction commands.

## Craft Patterns Applied (8 of 16)
1. **Tonal OKLCH layering without drop shadows** (3-tier `--prim-*` → `--surface-*`/`--text-*`/`--border-*`/`--accent-*`).
2. **Hairline-topped numbered spec strips** (`01`, `02`, `03`, `04`) on workspace sections.
3. **Tight `2px`/`4px` technical radii** with concentric nested geometry (`child <= parent`).
4. **Two-tone editorial heading hierarchy** pairing high-contrast graphite ink with muted secondary metadata.
5. **Continuous `1px` structural gridlines** dividing KPI cells and table columns cleanly.
6. **`font-variant-numeric: tabular-nums`** across every byte count, latency, line/column, CVSS score, and coverage metric.
7. **Shortcut-rich `⌘K` keycaps** opening a full keyboard-navigable Command Palette (`Escape` restores focus).
8. **Theme-matched dark/light `favicon.svg`** with embedded `@media (prefers-color-scheme: dark)` rules.
