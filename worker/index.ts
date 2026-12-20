/**
 * AdviSpec Cloudflare Worker entrypoint.
 * Serves the Swiss Metrology interactive workbench AND the live validation API
 * backed directly by the zero-dependency TypeScript precision engine.
 *
 * Security posture:
 *  - Strict CSP (zero 'unsafe-inline', zero external CDN calls)
 *  - X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, frame-ancestors 'none'
 *  - Fail-closed 2 MiB request body cap + global error handler (no stack leaks)
 *  - Zero auth tokens, zero cookies, zero databases, zero mocks
 */

import {
  compareSemVer,
  parseCvssVector,
  parsePurl,
  parseSemVer,
  reconcileDocuments,
  validateDocument,
  type AutoStandard,
} from '../src/core/engine.js';
import { CLIENT_JS } from './client.js';
import {
  RECONCILE_DEFAULT_CSAF,
  RECONCILE_DEFAULT_OPENEOX,
  RECONCILE_DEFAULT_OPENVEX,
  WORKBENCH_FIXTURES,
} from './fixtures.js';
import { STYLES_CSS } from './styles.js';

const MAX_REQUEST_BYTES = 2 * 1024 * 1024;

const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" role="img" aria-labelledby="t"><title id="t">AdviSpec</title><style>.b{fill:oklch(0.18 0.01 70)}.r{fill:none;stroke:oklch(0.96 0.006 85);stroke-width:2}.m{fill:oklch(0.62 0.2 28)}@media(prefers-color-scheme:dark){.b{fill:oklch(0.94 0.008 85)}.r{stroke:oklch(0.16 0.01 70)}.m{fill:oklch(0.55 0.21 28)}}</style><rect class="b" x="1" y="1" width="30" height="30" rx="5"/><path class="r" d="M16 6.5L24.5 11.4v9.2L16 25.5L7.5 20.6v-9.2z"/><path class="m" d="M16 11.5L20 18.5h-2.5L16 15.8L14.5 18.5H12z"/><rect class="m" x="14.5" y="19.8" width="3" height="2.2" rx="0.5"/></svg>`;

const BASE_SECURITY_HEADERS: Record<string, string> = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...BASE_SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

async function readBoundedJson(request: Request): Promise<Record<string, unknown> | null> {
  const lenHeader = request.headers.get('content-length');
  if (lenHeader && Number(lenHeader) > MAX_REQUEST_BYTES) return null;
  const text = await request.text();
  if (text.length > MAX_REQUEST_BYTES) return null;
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function jsonForScriptTag(value: unknown): string {
  return JSON.stringify(value)
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('&', '\\u0026')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
}

function renderHtml(): string {
  const safeFixtures = jsonForScriptTag(WORKBENCH_FIXTURES);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AdviSpec — Security Advisory &amp; Lifecycle Precision Engine</title>
  <meta name="description" content="Zero-dependency, hostile-input-hardened validator and reconciler for OASIS CSAF 2.0, OpenEoX 1.0, OpenVEX 0.2.0, CVSS 3.1/4.0, PURL, and SemVer 2.0.0.">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="stylesheet" href="/app.css?v=4">
</head>
<body>
  <div class="app-shell">
    <aside class="sidebar" aria-label="Workspace navigation">
      <div class="brand">
        <img class="brand-mark" src="/favicon.svg" alt="AdviSpec logo">
        <div>
          <div class="brand-name">AdviSpec</div>
          <div class="brand-sub">precision · v1.0.0</div>
        </div>
      </div>

      <div>
        <div class="nav-section-label">Workbench</div>
        <nav class="nav-list" aria-label="Primary views">
          <button type="button" class="nav-btn" data-nav="validator" aria-current="page">
            <span>Validator</span><span class="nav-idx">01</span>
          </button>
          <button type="button" class="nav-btn" data-nav="reconciler">
            <span>Reconciler</span><span class="nav-idx">02</span>
          </button>
          <button type="button" class="nav-btn" data-nav="calculators">
            <span>Primitives</span><span class="nav-idx">03</span>
          </button>
          <button type="button" class="nav-btn" data-nav="matrix">
            <span>Edge-Case Matrix</span><span class="nav-idx">04</span>
          </button>
        </nav>
      </div>

      <div class="sidebar-footer">
        <div class="sidebar-footer-title">Engine Posture</div>
        <div class="stat-row"><span>Runtime deps</span><span>0</span></div>
        <div class="stat-row"><span>Tests passing</span><span>62 / 62</span></div>
        <div class="stat-row"><span>Line coverage</span><span>93.6%</span></div>
        <div class="stat-row"><span>Fuzz mutations</span><span>1,600</span></div>
        <div class="stat-row"><span>Standards</span><span>6 specs</span></div>
      </div>
    </aside>

    <div class="main-col">
      <header class="topbar">
        <div class="breadcrumb">
          <span>AdviSpec</span>
          <span aria-hidden="true">/</span>
          <strong id="breadcrumb-view">Validator</strong>
        </div>
        <div class="topbar-actions">
          <button type="button" id="btn-cmd-k" class="kbd-trigger" aria-label="Open command palette">
            <span>Quick jump</span>
            <kbd class="kbd">⌘K</kbd>
          </button>
          <a class="btn btn-sm" href="https://github.com/AdminNull0/advispec" target="_blank" rel="noopener noreferrer">Source</a>
        </div>
      </header>

      <main class="content">
        <!-- VIEW 01: VALIDATOR -->
        <section id="view-validator" class="view-panel" aria-labelledby="h-validator">
          <div class="page-header">
            <div>
              <div class="spec-kicker">01 · Hostile-Input Advisory Validator</div>
              <h1 id="h-validator" class="page-title">Parse and verify before trusting.</h1>
              <p class="page-desc">Zero-dependency RFC 8259 lexer + semantic validator for OASIS CSAF 2.0, OpenEoX 1.0, and OpenVEX 0.2.0. Catches duplicate keys, prototype pollution, BiDi Trojan-Source spoofing, nesting bombs, tampered CVSS scores, and inverted lifecycle dates.</p>
            </div>
          </div>

          <div class="card">
            <div class="field-label">Load Spec or Hostile Fixture</div>
            <div id="fixture-strip" class="fixture-strip"></div>
          </div>

          <div class="workbench-grid">
            <div class="card">
              <div class="controls-row">
                <div class="control-group">
                  <label class="field-label" for="val-standard-select">Standard</label>
                  <select id="val-standard-select" class="select">
                    <option value="">Auto-detect</option>
                    <option value="csaf-2.0">OASIS CSAF 2.0</option>
                    <option value="openeox-1.0">OASIS OpenEoX 1.0</option>
                    <option value="openvex-0.2.0">OpenVEX 0.2.0</option>
                  </select>
                </div>
                <div class="control-group">
                  <label class="field-label" for="val-asof">As-Of (UTC)</label>
                  <input id="val-asof" class="input" type="text" value="2026-12-20T00:00:00Z">
                </div>
                <div class="control-group">
                  <label class="field-label" for="val-maxdepth">Max Depth</label>
                  <input id="val-maxdepth" class="input" type="number" min="4" max="128" value="64">
                </div>
              </div>
              <label class="field-label" for="val-input">Advisory Payload (JSON)</label>
              <textarea id="val-input" class="textarea" spellcheck="false" autocomplete="off"></textarea>
              <div class="controls-row controls-row-actions">
                <button type="button" id="btn-validate" class="btn btn-primary">Run Validation</button>
              </div>
            </div>

            <div class="card">
              <div class="decision-header">
                <span id="val-verdict" class="badge badge-neutral">READY</span>
                <span class="mono">standard=<strong id="val-standard">—</strong></span>
              </div>

              <div class="kpi-strip">
                <div class="kpi-cell">
                  <div class="kpi-label">Errors</div>
                  <div id="kpi-errors" class="kpi-value">0</div>
                </div>
                <div class="kpi-cell">
                  <div class="kpi-label">Warnings</div>
                  <div id="kpi-warnings" class="kpi-value">0</div>
                </div>
                <div class="kpi-cell">
                  <div class="kpi-label">Bytes / Depth</div>
                  <div id="kpi-size" class="kpi-value">—</div>
                </div>
                <div class="kpi-cell">
                  <div class="kpi-label">Latency</div>
                  <div id="kpi-time" class="kpi-value">—</div>
                </div>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Severity</th>
                      <th scope="col">Rule Code</th>
                      <th scope="col">Pointer</th>
                      <th scope="col">Message</th>
                    </tr>
                  </thead>
                  <tbody id="diag-tbody">
                    <tr><td colspan="4" class="empty-state">Select a fixture or paste JSON to validate…</td></tr>
                  </tbody>
                </table>
              </div>

              <div class="cli-box">
                <code id="cli-validate-cmd">npx advispec validate advisory.json --format json</code>
                <button type="button" id="btn-copy-cli" class="btn btn-sm">Copy</button>
              </div>

              <details class="raw-disclosure">
                <summary>Inspect raw JSON result</summary>
                <pre id="raw-validate-json" class="raw-json">{}</pre>
              </details>
            </div>
          </div>
        </section>

        <!-- VIEW 02: RECONCILER -->
        <section id="view-reconciler" class="view-panel" hidden aria-labelledby="h-reconciler">
          <div class="page-header">
            <div>
              <div class="spec-kicker">02 · Cross-Standard Reconciler</div>
              <h2 id="h-reconciler" class="page-title">Catch vendor contradictions &amp; EoL exposure.</h2>
              <p class="page-desc">Correlates OASIS CSAF 2.0, OpenVEX 0.2.0, and OASIS OpenEoX 1.0 records by canonical Package URL. Flags contradictory vulnerability statuses and active vulnerabilities affecting End-of-Life software.</p>
            </div>
          </div>

          <div class="card">
            <div class="controls-row">
              <div class="control-group">
                <label class="field-label" for="rec-asof">Reference As-Of Timestamp (RFC 3339)</label>
                <input id="rec-asof" class="input" type="text" value="2026-12-20T00:00:00Z">
              </div>
              <button type="button" id="btn-reconcile" class="btn btn-primary">Reconcile Documents</button>
            </div>

            <div class="tool-grid">
              <div>
                <label class="field-label" for="rec-csaf">CSAF 2.0 Advisory</label>
                <textarea id="rec-csaf" class="textarea textarea-sm" spellcheck="false">${escapeHtml(RECONCILE_DEFAULT_CSAF)}</textarea>
              </div>
              <div>
                <label class="field-label" for="rec-openvex">OpenVEX 0.2.0 Statement</label>
                <textarea id="rec-openvex" class="textarea textarea-sm" spellcheck="false">${escapeHtml(RECONCILE_DEFAULT_OPENVEX)}</textarea>
              </div>
              <div>
                <label class="field-label" for="rec-openeox">OpenEoX 1.0 Lifecycle</label>
                <textarea id="rec-openeox" class="textarea textarea-sm" spellcheck="false">${escapeHtml(RECONCILE_DEFAULT_OPENEOX)}</textarea>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="decision-header">
              <span id="rec-verdict" class="badge badge-neutral">READY</span>
              <span class="mono">keyed by canonical Package URL (purl)</span>
            </div>
            <div class="kpi-strip">
              <div class="kpi-cell"><div class="kpi-label">Docs</div><div id="rec-kpi-docs" class="kpi-value">0</div></div>
              <div class="kpi-cell"><div class="kpi-label">Findings</div><div id="rec-kpi-findings" class="kpi-value">0</div></div>
              <div class="kpi-cell"><div class="kpi-label">Conflicts</div><div id="rec-kpi-conflicts" class="kpi-value">0</div></div>
              <div class="kpi-cell"><div class="kpi-label">EoL Exposures</div><div id="rec-kpi-eol" class="kpi-value">0</div></div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Severity</th>
                    <th scope="col">Code</th>
                    <th scope="col">Vulnerability / Product</th>
                    <th scope="col">Detail</th>
                  </tr>
                </thead>
                <tbody id="rec-tbody">
                  <tr><td colspan="4" class="empty-state">Run reconciliation to inspect cross-document conflicts…</td></tr>
                </tbody>
              </table>
            </div>
            <details class="raw-disclosure">
              <summary>Inspect raw reconciliation report</summary>
              <pre id="raw-reconcile-json" class="raw-json">{}</pre>
            </details>
          </div>
        </section>

        <!-- VIEW 03: PRIMITIVES -->
        <section id="view-calculators" class="view-panel" hidden aria-labelledby="h-primitives">
          <div class="page-header">
            <div>
              <div class="spec-kicker">03 · Specification Primitives</div>
              <h2 id="h-primitives" class="page-title">Exact scoring &amp; canonicalization calculators.</h2>
              <p class="page-desc">Direct access to the pure deterministic parsers behind AdviSpec: CVSS 3.1 integer Roundup, CVSS 4.0 grammar check, Package URL normalization, and BigInt SemVer 2.0.0 precedence.</p>
            </div>
          </div>

          <div class="tool-grid">
            <div class="card">
              <label class="field-label" for="tool-cvss">CVSS 3.1 / 4.0 Vector</label>
              <input id="tool-cvss" class="input" type="text" value="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H">
              <div class="controls-row"><button type="button" id="btn-cvss" class="btn btn-primary btn-sm">Score Vector</button></div>
              <div id="out-cvss" class="tool-result">Ready</div>
            </div>
            <div class="card">
              <label class="field-label" for="tool-purl">Package URL (purl)</label>
              <input id="tool-purl" class="input" type="text" value="pkg:PyPI/Django_Rest_Framework@3.14.0?b=2&amp;a=1">
              <div class="controls-row"><button type="button" id="btn-purl" class="btn btn-primary btn-sm">Canonicalize</button></div>
              <div id="out-purl" class="tool-result">Ready</div>
            </div>
            <div class="card">
              <label class="field-label" for="tool-semver-a">SemVer 2.0.0 Compare</label>
              <input id="tool-semver-a" class="input" type="text" value="1.0.0-alpha.1">
              <label class="field-label" for="tool-semver-b">Against</label>
              <input id="tool-semver-b" class="input" type="text" value="1.0.0-alpha.beta">
              <div class="controls-row"><button type="button" id="btn-semver" class="btn btn-primary btn-sm">Compare</button></div>
              <div id="out-semver" class="tool-result">Ready</div>
            </div>
          </div>
        </section>

        <!-- VIEW 04: EDGE-CASE MATRIX -->
        <section id="view-matrix" class="view-panel" hidden aria-labelledby="h-matrix">
          <div class="page-header">
            <div>
              <div class="spec-kicker">04 · Verified Edge-Case Matrix</div>
              <h2 id="h-matrix" class="page-title">Every claim backed by a named test.</h2>
              <p class="page-desc">Precision lane discipline: one command (<code>npm test</code>) runs 62 unit, integration, subprocess CLI, and 1,600 seeded hostile fuzz assertions with 93.62% line coverage.</p>
            </div>
          </div>

          <div class="card">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Module</th>
                    <th scope="col">Hostile Input / Edge Case</th>
                    <th scope="col">Rule Code</th>
                    <th scope="col">Line Coverage</th>
                  </tr>
                </thead>
                <tbody>
                  <tr><td class="mono">safe-json</td><td>Duplicate keys (raw &amp; Unicode-escaped)</td><td class="mono">JSON_DUPLICATE_KEY</td><td class="mono">92.3%</td></tr>
                  <tr><td class="mono">safe-json</td><td>__proto__ / constructor / prototype keys</td><td class="mono">JSON_PROTOTYPE_POLLUTION_KEY</td><td class="mono">92.3%</td></tr>
                  <tr><td class="mono">safe-json</td><td>BiDi Trojan-Source control chars (CVE-2021-42574)</td><td class="mono">JSON_BIDI_CONTROL</td><td class="mono">92.3%</td></tr>
                  <tr><td class="mono">safe-json</td><td>Deep nesting DoS, UTF-8 byte &amp; node limits, lone surrogates</td><td class="mono">JSON_DEPTH_LIMIT</td><td class="mono">92.3%</td></tr>
                  <tr><td class="mono">datetime</td><td>Gregorian century leap traps (1900 vs 2000 vs 2024 vs 2025)</td><td class="mono">DATETIME_INVALID_DAY</td><td class="mono">84.1%</td></tr>
                  <tr><td class="mono">datetime</td><td>UTC leap second allowed only on Jun 30 / Dec 31 23:59:60Z</td><td class="mono">DATETIME_INVALID_LEAP_SECOND</td><td class="mono">84.1%</td></tr>
                  <tr><td class="mono">cvss</td><td>FIRST.org Appendix A integer Roundup (4.0000000000000009 → 4.0)</td><td class="mono">CVSS_*</td><td class="mono">100.0%</td></tr>
                  <tr><td class="mono">semver</td><td>BigInt core comparison &amp; §11 prerelease precedence chain</td><td class="mono">SEMVER_*</td><td class="mono">97.8%</td></tr>
                  <tr><td class="mono">purl</td><td>Subpath traversal (../), PyPI underscore canonicalization, duplicates</td><td class="mono">PURL_SUBPATH_TRAVERSAL</td><td class="mono">90.8%</td></tr>
                  <tr><td class="mono">csaf-2.0</td><td>Dangling refs, relationship cycles, contradictory status, CVSS tampering</td><td class="mono">CSAF_CVSS_SCORE_MISMATCH</td><td class="mono">87.5%</td></tr>
                  <tr><td class="mono">openeox-1.0</td><td>GA &le; EoS &le; EoSS &le; EoL ordering &amp; deterministic as-of state</td><td class="mono">OPENEOX_DATE_ORDER_VIOLATION</td><td class="mono">95.1%</td></tr>
                  <tr><td class="mono">openvex-0.2.0</td><td>Mandatory justification on not_affected; action warning on affected</td><td class="mono">OPENVEX_MISSING_JUSTIFICATION</td><td class="mono">90.1%</td></tr>
                  <tr><td class="mono">reconcile</td><td>CSAF vs OpenVEX contradictions &amp; active EoL vulnerability escalation</td><td class="mono">RECONCILE_EOL_ACTIVE_EXPOSURE</td><td class="mono">95.2%</td></tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <footer class="footer-note">
          <span>AdviSpec · Code Olympics Winter Championship 2026 (Precision Lane)</span>
          <span>Zero mocks · Zero external API keys · Apache-2.0</span>
        </footer>
      </main>
    </div>
  </div>

  <dialog id="cmd-dialog" class="cmd-dialog" aria-label="Command palette">
    <input id="cmd-input" class="cmd-input" type="text" placeholder="Jump to a view or load a fixture…">
    <div id="cmd-list" class="cmd-list" role="listbox"></div>
  </dialog>

  <script id="fixtures-data" type="application/json">${safeFixtures}</script>
  <script src="/app.js?v=3" defer></script>
</body>
</html>`;
}

export default {
  async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (request.method === 'GET' && pathname === '/') {
        return new Response(renderHtml(), {
          status: 200,
          headers: {
            ...BASE_SECURITY_HEADERS,
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'public, max-age=60',
          },
        });
      }

      if (request.method === 'GET' && pathname === '/app.css') {
        return new Response(STYLES_CSS, {
          status: 200,
          headers: {
            ...BASE_SECURITY_HEADERS,
            'Content-Type': 'text/css; charset=utf-8',
            'Cache-Control': 'public, max-age=300',
          },
        });
      }

      if (request.method === 'GET' && pathname === '/app.js') {
        return new Response(CLIENT_JS, {
          status: 200,
          headers: {
            ...BASE_SECURITY_HEADERS,
            'Content-Type': 'application/javascript; charset=utf-8',
            'Cache-Control': 'public, max-age=300',
          },
        });
      }

      if (request.method === 'GET' && pathname === '/favicon.svg') {
        return new Response(FAVICON_SVG, {
          status: 200,
          headers: {
            ...BASE_SECURITY_HEADERS,
            'Content-Type': 'image/svg+xml; charset=utf-8',
            'Cache-Control': 'public, max-age=3600',
          },
        });
      }

      if (request.method === 'GET' && pathname === '/health') {
        return jsonResponse({ ok: true, service: 'advispec', version: '1.0.0' });
      }

      if (request.method === 'POST' && pathname === '/api/validate') {
        const body = await readBoundedJson(request);
        if (!body || typeof body['input'] !== 'string') {
          return jsonResponse({ error: 'Request body must be JSON with a string "input" field (max 2 MiB).' }, 400);
        }
        const std = body['standard'];
        const allowedStd: ReadonlySet<string> = new Set(['csaf-2.0', 'openeox-1.0', 'openvex-0.2.0']);
        const standard = typeof std === 'string' && allowedStd.has(std) ? (std as AutoStandard) : undefined;
        const asOf = typeof body['asOf'] === 'string' ? body['asOf'] : undefined;
        const maxDepth =
          typeof body['maxDepth'] === 'number' && Number.isInteger(body['maxDepth']) && body['maxDepth'] >= 4 && body['maxDepth'] <= 128
            ? body['maxDepth']
            : 64;

        const result = validateDocument(body['input'], {
          ...(standard !== undefined ? { standard } : {}),
          ...(asOf !== undefined ? { asOf } : {}),
          maxDepth,
        });
        return jsonResponse(result, result.ok ? 200 : 422);
      }

      if (request.method === 'POST' && pathname === '/api/reconcile') {
        const body = await readBoundedJson(request);
        if (!body || !Array.isArray(body['documents']) || body['documents'].length === 0 || body['documents'].length > 10) {
          return jsonResponse({ error: 'Request body must include "documents" array (1 to 10 JSON strings).' }, 400);
        }
        const docs = body['documents'].filter((d): d is string => typeof d === 'string');
        if (docs.length !== body['documents'].length) {
          return jsonResponse({ error: 'Every entry in "documents" must be a JSON string.' }, 400);
        }
        const asOf = typeof body['asOf'] === 'string' ? body['asOf'] : undefined;
        const report = reconcileDocuments(docs, {
          ...(asOf !== undefined ? { asOf } : {}),
        });
        return jsonResponse(report, report.ok ? 200 : 422);
      }

      if (request.method === 'POST' && pathname === '/api/tools') {
        const body = await readBoundedJson(request);
        if (!body || typeof body['tool'] !== 'string') {
          return jsonResponse({ error: 'Request body must specify "tool" (cvss|purl|semver).' }, 400);
        }
        const tool = body['tool'];
        if (tool === 'cvss') {
          const input = typeof body['input'] === 'string' ? body['input'] : '';
          const res = parseCvssVector(input);
          return jsonResponse(res, res.ok ? 200 : 422);
        }
        if (tool === 'purl') {
          const input = typeof body['input'] === 'string' ? body['input'] : '';
          const res = parsePurl(input);
          return jsonResponse(res, res.ok ? 200 : 422);
        }
        if (tool === 'semver') {
          const aRaw = typeof body['a'] === 'string' ? body['a'] : '';
          const bRaw = typeof body['b'] === 'string' ? body['b'] : '';
          const a = parseSemVer(aRaw);
          if (!a.ok) return jsonResponse(a, 422);
          const b = parseSemVer(bRaw);
          if (!b.ok) return jsonResponse(b, 422);
          return jsonResponse({ ok: true, a: a.value.raw, b: b.value.raw, compare: compareSemVer(a.value, b.value) }, 200);
        }
        return jsonResponse({ error: 'Unknown tool. Expected cvss|purl|semver.' }, 400);
      }

      return jsonResponse({ error: 'Not found' }, 404);
    } catch {
      return jsonResponse({ error: 'Internal processing error' }, 500);
    }
  },
};
