# AdviSpec — Security Advisory & Lifecycle Precision Engine

**Discipline:** `Precision` (*Code Olympics Winter Championship 2026 — Edition 03*)  
**Live Interactive Workbench (no account required):** https://advispec.admin-null0.workers.dev  
**Demo Video:** https://youtu.be/FD3S8HzMpr4  
**Source Repository:** https://github.com/AdminNull0/advispec  
**License:** Apache-2.0

![AdviSpec Workbench detecting tampered CVSS, date inversion, dangling product ref, and contradictory status](docs/workbench-preview.png)

> Zero-dependency, hostile-input-hardened deterministic validator, cross-standard reconciler, and CLI for **OASIS CSAF 2.0**, **OASIS OpenEoX 1.0**, **OpenVEX 0.2.0**, **CVSS 3.1 / 4.0**, **Package URL (`purl`)**, and **SemVer 2.0.0**.

---

## One-Command Verification (Precision Lane)

Requires **Node.js 22+**. Zero external runtime dependencies and zero paid API keys.

```bash
npm ci && npm test
```

For full line, branch, and function coverage reporting:

```bash
npm run test:coverage
```

### Latest Verified Output

```text
tests 62 | suites 11 | pass 62 | fail 0 | skipped 0
line coverage: 93.62% | branch coverage: 88.23% | function coverage: 98.76%
fuzz resilience: 1,600 deterministic seeded hostile mutations (0 crashes, 100% reproducible)
```

| File | Line % | Branch % | Function % |
| --- | ---: | ---: | ---: |
| `src/standards/cvss.ts` | 100.00% | 100.00% | 100.00% |
| `src/core/engine.ts` | 100.00% | 100.00% | 100.00% |
| `src/core/types.ts` | 100.00% | 100.00% | 100.00% |
| `src/standards/semver.ts` | 97.81% | 95.52% | 100.00% |
| `src/core/reconcile.ts` | 95.24% | 89.29% | 71.43% |
| `src/standards/openeox.ts` | 95.06% | 93.75% | 100.00% |
| `src/core/safe-json.ts` | 92.34% | 94.23% | 100.00% |
| `src/standards/purl.ts` | 90.77% | 87.67% | 100.00% |
| `src/standards/openvex.ts` | 90.11% | 83.61% | 100.00% |
| `src/standards/csaf.ts` | 87.52% | 76.54% | 100.00% |
| `src/cli.ts` | 86.49% | 44.19% | 100.00% |
| **All files** | **93.62%** | **88.23%** | **98.76%** |

*(Measurements from Node.js 22 `--experimental-test-coverage` prior to the minor pointer-segment and CLI `--help` fixes; re-run `npm run test:coverage` locally to inspect exact current numbers.)*

---

## Run the CLI

```bash
npm run build

# Validate any CSAF 2.0, OpenEoX 1.0, or OpenVEX 0.2.0 advisory (or stdin with '-')
node dist/src/cli.js validate advisory.json --format text
echo '{"a":1,"a":2}' | node dist/src/cli.js validate - --format json

# Reconcile CSAF + OpenVEX + OpenEoX against a deterministic UTC reference timestamp
node dist/src/cli.js reconcile csaf.json openvex.json openeox.json --as-of 2026-12-20T00:00:00Z

# Primitive calculators
node dist/src/cli.js cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
node dist/src/cli.js purl "pkg:PyPI/Django_Rest_Framework@3.14.0?b=2&a=1"
node dist/src/cli.js semver 1.0.0-alpha.1 1.0.0-alpha.beta
```

Exit codes: `0` = valid / aligned · `1` = validation error or cross-standard conflict · `2` = CLI usage or file error.

---

## Architecture & Key Design Decisions

1. **Custom hostile-safe RFC 8259 JSON lexer (`src/core/safe-json.ts`) instead of `JSON.parse()`:**
   - Standard `JSON.parse()` silently overwrites duplicate object keys (*last key wins*), creating parser-differential attacks where a validator approves key #1 while a downstream consumer acts on key #2.
   - Our lexer rejects duplicate keys (including Unicode-escaped duplicates like `"a"` vs `"\u0061"`), blocks prototype-pollution keys (`__proto__`, `constructor`, `prototype`), uses null-prototype objects internally, rejects Unicode BiDi Trojan-Source control characters (`CVE-2021-42574`), rejects lone UTF-16 surrogates and UTF-8 BOMs, enforces byte/depth/node limits without stack overflow, and emits exact RFC 6901 JSON Pointers paired with 1-based `line:column`.
2. **Exact integer CVSS 3.1 `Roundup` (`src/standards/cvss.ts`):**
   - Implements FIRST.org CVSS 3.1 Appendix A scaling (`Math.round(value * 100_000)`) so IEEE-754 representation noise like `4.0000000000000009` stays `4.0` instead of jumping to `4.1`.
   - Cross-checks declared `baseScore` inside CSAF 2.0 advisories and flags tampering (`CSAF_CVSS_SCORE_MISMATCH`).
3. **Strict Gregorian RFC 3339 calendar (`src/core/datetime.ts`):**
   - V8 `Date.parse()` silently rolls `"2025-02-29"` forward to March 2. We enforce exact leap-year/century rules (`1900` false, `2000` true, `2024` true, `2025` false), timezone offset bounds (`±23:59`), and RFC 3339 leap-second boundaries (`23:59:60Z` only on June 30 / Dec 31).
4. **BigInt SemVer 2.0.0 (`src/standards/semver.ts`) & canonical Package URL (`src/standards/purl.ts`):**
   - Arbitrary-precision `BigInt` core and numeric prerelease comparison avoids precision loss above `2^53 - 1`.
   - PURL rejects `../` subpath traversal, duplicate/empty qualifiers, bad percent-encoding, and canonicalizes PyPI underscores/case and sorted qualifiers.
5. **Semantic cross-reference validation & cross-standard reconciliation:**
   - **CSAF 2.0 (`src/standards/csaf.ts`):** tracking revision monotonicity, duplicate `product_id`s, dangling refs, DFS cycle detection on `product_tree.relationships`, contradictory `product_status` membership, VEX missing justification warnings, embedded CVSS/PURL verification.
   - **OpenEoX 1.0 (`src/standards/openeox.ts`):** enforces `GA <= EoS <= EoSS <= EoL` invariants and evaluates exact UTC lifecycle state (`pre-release`, `general-availability`, `end-of-sales`, `end-of-security-support`, `end-of-life`) + whole days remaining.
   - **OpenVEX 0.2.0 (`src/standards/openvex.ts`):** requires justification or `impact_statement` on `not_affected` and warns on `affected` without `action_statement`.
   - **Reconciler (`src/core/reconcile.ts`):** joins all three standards by canonical `purl`, flagging `RECONCILE_STATUS_CONFLICT` (`affected` vs `not_affected`/`fixed`) and `RECONCILE_EOL_ACTIVE_EXPOSURE`.
6. **Zero-dependency portable core + strict-CSP Cloudflare Workers workbench (`worker/`):**
   - The exact same TypeScript core runs in both the Node.js 22 CLI and the live Cloudflare Worker isolate (`~2 ms` startup, strict CSP with zero `'unsafe-inline'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`).

---

## Named Edge-Case Matrix (All Backed by Automated Tests)

| Test Suite | Edge Cases Covered | Rule Code(s) |
| --- | --- | --- |
| `tests/safe-json.test.ts` | Empty input, UTF-8 BOM, duplicate keys (raw & `\u0061`), `__proto__`/`constructor`/`prototype`, BiDi Trojan Source (`U+202E`), valid emoji surrogates vs lone high/low surrogates, depth limit, UTF-8 byte limit, node limit, trailing commas, leading zeros, unescaped control chars, trailing garbage, IEEE-754 overflow, RFC 6901 `~1`/`~0` escaping | `JSON_*` |
| `tests/datetime-semver-purl.test.ts` | Leap years (`1900`, `2000`, `2024`, `2025`, `2100`), Apr 31, TZ offset equivalence & out-of-range (`+24:00`, `-05:60`), missing TZ, leap seconds (`23:59:60Z`), negative day intervals, SemVer §11 chain, build metadata equivalence, leading `v` & leading zeros, `BigInt` overflow comparison, PyPI `_→-` & qualifier sorting, scoped `@angular/core`, `../` traversal | `DATETIME_*`, `SEMVER_*`, `PURL_*` |
| `tests/cvss.test.ts` | Official CVSS 3.1 vectors (0.0 through 10.0), optional temporal/environmental metrics, Appendix A integer `Roundup` trap (`4.0000000000000009 → 4.0`), CVSS 4.0 syntax & missing `AT`, duplicate/unknown/invalid metrics | `CVSS_*` |
| `tests/csaf-openeox-openvex.test.ts` | Nested branches, CVSS 4.0 inside CSAF, duplicate `product_id`, dangling refs, contradictory `product_status`, tampered CVSS `baseScore`, date inversions, DFS & self-relationship cycles, invalid categories/flags/CVEs, VEX justification warnings, all 5 OpenEoX states, OpenEoX date inversions, cross-standard conflicts & active EoL escalation | `CSAF_*`, `OPENEOX_*`, `OPENVEX_*`, `RECONCILE_*` |
| `tests/fuzz-property.test.ts` | **1,200** deterministic seeded mutations against `validateDocument` + **400** seeded inputs across primitive parsers (zero throws, identical outputs on replay, bounded latency `< 50 ms` on depth-200 bombs) | Determinism & latency invariants |
| `tests/cli.test.ts` | Subprocess tests for `--help` (`0`), invalid flags/commands (`2`), missing file (`2`), stdin validation (`1`), `cvss`/`purl`/`semver`/`reconcile` in both text and JSON formats | Exit codes `0`/`1`/`2` |

---

## Honest Limitations (Not Covered by This Release)

- Does **not** fetch remote advisory URIs, resolve external DNS, or download SBOM/VEX artifacts from URLs (intentionally offline/deterministic to eliminate SSRF and network nondeterminism).
- Does **not** verify detached OpenPGP/GPG/Sigstore cryptographic signatures.
- CVSS **3.1** computes exact Base Scores per FIRST.org Appendix A; Temporal/Environmental scoring adjustments and CVSS **4.0** MacroVector numerical scoring tables are out of scope (CVSS 4.0 validates strict vector grammar and mandatory base metrics).
- `src/standards/csaf.ts` checks core structural and cross-reference invariants rather than loading the full external JSON Schema draft-07 document.

---

## AI Tools Disclosure (Rule R7)

AI coding assistants (Antigravity / Gemini) were used during the competition build window (`2026-12-18 18:00 UTC` – `2026-12-21 18:00 UTC`) to accelerate TypeScript scaffolding, CSS layout polish, test authoring, and documentation drafting. Every parser invariant, mathematical formula (FIRST.org CVSS 3.1 integer `Roundup`, Gregorian leap-year/leap-second rules, SemVer 2.0.0 §11 precedence, PURL canonicalization, OASIS CSAF/OpenEoX/OpenVEX cross-reference rules), and security boundary was validated against real automated tests (`npm test`), live Cloudflare Workers probes, static security/UI/SVG audits, and Playwright browser QA. No third-party pre-existing project code was reused.
