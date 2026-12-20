/**
 * 3-tier DTCG-inspired OKLCH design tokens & Swiss Metrology stylesheet.
 * Strictly logical CSS properties only, zero blurred drop shadows,
 * GPU-composited transitions only, and WCAG 2.2 AA focus rings.
 */

export const STYLES_CSS = `
:root {
  color-scheme: light;

  /* Tier 1: Primitives (referenced only by Tier 2 semantic aliases) */
  --prim-stone-0: oklch(0.99 0.003 85);
  --prim-stone-50: oklch(0.972 0.006 85);
  --prim-stone-100: oklch(0.945 0.008 82);
  --prim-stone-200: oklch(0.87 0.01 80);
  --prim-stone-300: oklch(0.76 0.012 78);
  --prim-ink-900: oklch(0.18 0.012 70);
  --prim-ink-700: oklch(0.36 0.012 72);
  --prim-ink-500: oklch(0.5 0.01 75);
  --prim-vermilion-600: oklch(0.53 0.19 28);
  --prim-vermilion-700: oklch(0.45 0.18 28);
  --prim-vermilion-50: oklch(0.955 0.025 32);
  --prim-forest-700: oklch(0.42 0.12 152);
  --prim-forest-50: oklch(0.95 0.025 152);
  --prim-amber-700: oklch(0.48 0.12 72);
  --prim-amber-50: oklch(0.96 0.03 80);
  --prim-radius-xs: 2px;
  --prim-radius-sm: 4px;

  /* Tier 2: Semantic Aliases */
  --surface-canvas: var(--prim-stone-50);
  --surface-panel: var(--prim-stone-0);
  --surface-subtle: var(--prim-stone-100);
  --text-primary: var(--prim-ink-900);
  --text-secondary: var(--prim-ink-700);
  --text-muted: var(--prim-ink-500);
  --border-subtle: var(--prim-stone-200);
  --border-strong: var(--prim-stone-300);
  --accent-primary: var(--prim-vermilion-600);
  --accent-hover: var(--prim-vermilion-700);
  --accent-soft: var(--prim-vermilion-50);
  --status-pass-fg: var(--prim-forest-700);
  --status-pass-bg: var(--prim-forest-50);
  --status-warn-fg: var(--prim-amber-700);
  --status-warn-bg: var(--prim-amber-50);
  --status-fail-fg: var(--prim-vermilion-700);
  --status-fail-bg: var(--prim-vermilion-50);

  /* Tier 3: Component & Layout Tokens */
  --sidebar-width: 244px;
  --topbar-height: 56px;
  --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", sans-serif;
  --font-mono: ui-monospace, "Cascadia Code", "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

html,
body {
  margin: 0;
  padding: 0;
  min-block-size: 100vh;
  background: var(--surface-canvas);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  scroll-padding-block-start: calc(var(--topbar-height) + 16px);
  scroll-padding-top: calc(var(--topbar-height) + 16px);
}

/* Focus-visible strictly >=2px with >=3:1 contrast (WCAG 2.4.13) */
:focus-visible {
  outline: 2px solid var(--accent-primary);
  outline-offset: 2px;
}

.app-shell {
  display: grid;
  grid-template-columns: var(--sidebar-width) minmax(0, 1fr);
  min-block-size: 100vh;
}

.sidebar {
  display: flex;
  flex-direction: column;
  gap: 20px;
  padding-block: 18px;
  padding-inline: 16px;
  background: var(--surface-panel);
  border-inline-end: 1px solid var(--border-subtle);
  position: sticky;
  inset-block-start: 0;
  block-size: 100vh;
  overflow-y: auto;
}

.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding-block-end: 14px;
  border-block-end: 1px solid var(--border-subtle);
}

.brand-mark {
  inline-size: 28px;
  block-size: 28px;
  flex-shrink: 0;
}

.brand-name {
  font-size: 15px;
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.1;
}

.brand-sub {
  font-size: 11px;
  color: var(--text-muted);
  font-family: var(--font-mono);
}

.nav-section-label {
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-muted);
  margin-block-end: 6px;
  padding-inline: 8px;
}

.nav-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.nav-btn {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  inline-size: 100%;
  min-block-size: 36px;
  padding-block: 6px;
  padding-inline: 10px;
  border: 1px solid transparent;
  border-radius: var(--prim-radius-sm);
  background: transparent;
  color: var(--text-secondary);
  font: inherit;
  font-weight: 500;
  text-align: start;
  cursor: pointer;
  transition: opacity 140ms ease, transform 140ms ease;
}

.nav-btn:hover {
  background: var(--surface-subtle);
  color: var(--text-primary);
}

.nav-btn[aria-current="page"] {
  background: var(--surface-subtle);
  border-color: var(--border-subtle);
  color: var(--text-primary);
  font-weight: 600;
}

.nav-idx {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
}

.nav-btn[aria-current="page"] .nav-idx {
  color: var(--accent-primary);
}

.sidebar-footer {
  margin-block-start: auto;
  padding-block: 12px;
  padding-inline: 12px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-sm);
  background: var(--surface-canvas);
  font-size: 12px;
}

.sidebar-footer-title {
  font-weight: 600;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-secondary);
  margin-block-end: 6px;
}

.stat-row {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
  font-variant-numeric: tabular-nums;
  padding-block: 2px;
}

.main-col {
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
}

.topbar {
  position: sticky;
  inset-block-start: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-block-size: var(--topbar-height);
  padding-block: 8px;
  padding-inline: 24px;
  background: var(--surface-panel);
  border-block-end: 1px solid var(--border-subtle);
  flex-wrap: wrap;
}

.breadcrumb {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: var(--text-muted);
}

.breadcrumb strong {
  color: var(--text-primary);
  font-weight: 600;
}

.topbar-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.kbd-trigger {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-block-size: 32px;
  padding-block: 4px;
  padding-inline: 10px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-sm);
  background: var(--surface-canvas);
  color: var(--text-secondary);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}

.kbd {
  font-family: var(--font-mono);
  font-size: 10px;
  padding-block: 1px;
  padding-inline: 5px;
  border: 1px solid var(--border-strong);
  border-radius: var(--prim-radius-xs);
  background: var(--surface-panel);
  color: var(--text-primary);
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-block-size: 34px;
  padding-block: 6px;
  padding-inline: 14px;
  border: 1px solid var(--border-strong);
  border-radius: var(--prim-radius-sm);
  background: var(--surface-panel);
  color: var(--text-primary);
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  flex-shrink: 0;
  cursor: pointer;
  transition: opacity 140ms ease, transform 140ms ease;
}

.btn:hover {
  background: var(--surface-subtle);
}

.btn-primary {
  background: var(--accent-primary);
  border-color: var(--accent-primary);
  color: var(--prim-stone-0);
}

.btn-primary:hover {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
}

.btn-sm {
  min-block-size: 28px;
  padding-block: 4px;
  padding-inline: 10px;
  font-size: 12px;
  font-weight: 500;
}

.content {
  padding-block: 24px;
  padding-inline: 24px;
  display: flex;
  flex-direction: column;
  gap: 20px;
  max-inline-size: 1180px;
  inline-size: 100%;
}

.page-header {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  padding-block-end: 14px;
  border-block-end: 1px solid var(--border-subtle);
  flex-wrap: wrap;
}

.spec-kicker {
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--accent-primary);
  margin-block-end: 4px;
}

.page-title {
  margin: 0;
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.025em;
  line-height: 1.2;
}

.page-desc {
  margin-block: 6px 0;
  color: var(--text-secondary);
  max-inline-size: 72ch;
}

.view-panel {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.view-panel[hidden] {
  display: none;
}

.card {
  background: var(--surface-panel);
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-sm);
  padding-block: 16px;
  padding-inline: 18px;
  min-inline-size: 0;
}

.fixture-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-block-start: 10px;
}

.chip {
  min-block-size: 28px;
  padding-block: 4px;
  padding-inline: 10px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-xs);
  background: var(--surface-canvas);
  color: var(--text-secondary);
  font: inherit;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: opacity 120ms ease;
}

.chip:hover {
  border-color: var(--border-strong);
  color: var(--text-primary);
}

.chip[data-tone="hostile"] {
  border-color: var(--accent-primary);
  color: var(--status-fail-fg);
  background: var(--status-fail-bg);
}

.workbench-grid {
  display: grid;
  grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.1fr);
  gap: 16px;
  align-items: start;
}

.field-label {
  display: block;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-secondary);
  margin-block-end: 6px;
}

.controls-row {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  flex-wrap: wrap;
  margin-block-end: 12px;
}

.control-group {
  display: flex;
  flex-direction: column;
  min-inline-size: 150px;
  flex: 1 1 160px;
}

.input,
.select,
.textarea {
  inline-size: 100%;
  border: 1px solid var(--border-strong);
  border-radius: var(--prim-radius-xs);
  background: var(--surface-panel);
  color: var(--text-primary);
  font-family: var(--font-mono);
  font-size: 12.5px;
  padding-block: 7px;
  padding-inline: 10px;
}

.textarea {
  min-block-size: 320px;
  resize: vertical;
  line-height: 1.45;
  tab-size: 2;
}

.textarea-sm {
  min-block-size: 150px;
}

/* KPI Strip with continuous hairline dividers */
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-sm);
  background: var(--surface-panel);
  overflow: hidden;
}

.kpi-cell {
  padding-block: 12px;
  padding-inline: 14px;
  border-inline-end: 1px solid var(--border-subtle);
}

.kpi-cell:last-child {
  border-inline-end: none;
}

.kpi-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}

.kpi-value {
  margin-block-start: 4px;
  font-family: var(--font-mono);
  font-size: 19px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  line-height: 1.2;
}

.decision-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-block-end: 12px;
  flex-wrap: wrap;
}

.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding-block: 3px;
  padding-inline: 8px;
  border-radius: var(--prim-radius-xs);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  white-space: nowrap;
  flex-shrink: 0;
}

.badge-pass {
  background: var(--status-pass-bg);
  color: var(--status-pass-fg);
  border: 1px solid var(--status-pass-fg);
}

.badge-fail {
  background: var(--status-fail-bg);
  color: var(--status-fail-fg);
  border: 1px solid var(--status-fail-fg);
}

.badge-warn {
  background: var(--status-warn-bg);
  color: var(--status-warn-fg);
  border: 1px solid var(--status-warn-fg);
}

.badge-neutral {
  background: var(--surface-subtle);
  color: var(--text-secondary);
  border: 1px solid var(--border-subtle);
}

.table-wrap {
  overflow-x: auto;
  max-inline-size: 100%;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-xs);
  margin-block-start: 12px;
}

.controls-row-actions {
  margin-block-start: 12px;
  margin-block-end: 0;
}

.mono-code {
  font-family: var(--font-mono);
  font-size: 11.5px;
  white-space: nowrap;
}

table {
  inline-size: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}

th,
td {
  padding-block: 8px;
  padding-inline: 10px;
  text-align: start;
  border-block-end: 1px solid var(--border-subtle);
  vertical-align: top;
}

.cell-wrap {
  overflow-wrap: anywhere;
}

th {
  background: var(--surface-subtle);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-secondary);
  white-space: nowrap;
}

tr:last-child td {
  border-block-end: none;
}

.mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 12px;
}

.cli-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-block: 8px;
  padding-inline: 12px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-xs);
  background: var(--surface-canvas);
  font-family: var(--font-mono);
  font-size: 12px;
  margin-block-start: 12px;
}

.cli-box code {
  overflow-wrap: anywhere;
  min-inline-size: 0;
}

details.raw-disclosure {
  margin-block-start: 12px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-xs);
  background: var(--surface-canvas);
}

details.raw-disclosure summary {
  cursor: pointer;
  padding-block: 8px;
  padding-inline: 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
}

pre.raw-json {
  margin: 0;
  padding-block: 10px;
  padding-inline: 12px;
  border-block-start: 1px solid var(--border-subtle);
  font-family: var(--font-mono);
  font-size: 11.5px;
  max-block-size: 280px;
  overflow: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.tool-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
}

.tool-result {
  margin-block-start: 12px;
  padding-block: 10px;
  padding-inline: 12px;
  border: 1px solid var(--border-subtle);
  border-radius: var(--prim-radius-xs);
  background: var(--surface-canvas);
  font-family: var(--font-mono);
  font-size: 12px;
  overflow-wrap: anywhere;
}

.empty-state {
  padding-block: 24px;
  padding-inline: 16px;
  text-align: center;
  color: var(--text-muted);
  font-size: 13px;
}

.cmd-dialog {
  inline-size: min(560px, 92vw);
  padding: 0;
  border: 1px solid var(--border-strong);
  border-radius: var(--prim-radius-sm);
  background: var(--surface-panel);
  color: var(--text-primary);
}

.cmd-dialog::backdrop {
  background: oklch(0.15 0.01 70 / 0.42);
}

.cmd-input {
  inline-size: 100%;
  border: none;
  border-block-end: 1px solid var(--border-subtle);
  padding-block: 12px;
  padding-inline: 16px;
  font: inherit;
  font-size: 14px;
  background: var(--surface-panel);
  color: var(--text-primary);
}

.cmd-list {
  max-block-size: 300px;
  overflow-y: auto;
  padding-block: 6px;
}

.cmd-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  inline-size: 100%;
  border: none;
  background: transparent;
  padding-block: 9px;
  padding-inline: 16px;
  font: inherit;
  font-size: 13px;
  color: var(--text-primary);
  text-align: start;
  cursor: pointer;
}

.cmd-item:hover,
.cmd-item[aria-selected="true"] {
  background: var(--surface-subtle);
}

.footer-note {
  font-size: 11.5px;
  color: var(--text-muted);
  border-block-start: 1px solid var(--border-subtle);
  padding-block-start: 12px;
  display: flex;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.footer-note a {
  color: var(--text-secondary);
}

@media (max-width: 960px) {
  .app-shell {
    grid-template-columns: 1fr;
  }

  .sidebar {
    position: static;
    block-size: auto;
    border-inline-end: none;
    border-block-end: 1px solid var(--border-subtle);
    padding-block: 12px;
    padding-inline: 14px;
    gap: 10px;
  }

  .nav-list {
    flex-direction: row;
    flex-wrap: wrap;
    gap: 6px;
  }

  .nav-btn {
    inline-size: auto;
    min-block-size: 40px;
    padding-inline: 12px;
  }

  .sidebar-footer {
    display: none;
  }

  .topbar {
    padding-inline: 14px;
  }

  .content {
    padding-block: 16px;
    padding-inline: 14px;
  }

  .workbench-grid,
  .tool-grid {
    grid-template-columns: 1fr;
  }

  .kpi-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .kpi-cell:nth-child(2) {
    border-inline-end: none;
  }

  .kpi-cell:nth-child(1),
  .kpi-cell:nth-child(2) {
    border-block-end: 1px solid var(--border-subtle);
  }
}

@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    transition-duration: 0.01ms !important;
    animation-duration: 0.01ms !important;
  }
}
`;
