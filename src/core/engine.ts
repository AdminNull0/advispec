/**
 * Unified public entrypoint for AdviSpec.
 * Works identically in Node.js 22 CLI and Cloudflare Workers ES-module isolates.
 */

import { isCsafDocument, validateCsaf, type CsafSummary } from '../standards/csaf.js';
import { isOpenEoxDocument, validateOpenEox, type OpenEoxSummary } from '../standards/openeox.js';
import { isOpenVexDocument, validateOpenVex, type OpenVexSummary } from '../standards/openvex.js';
import { parseSafeJson } from './safe-json.js';
import type { AutoStandard, Diagnostic, ValidateOptions, ValidationResult } from './types.js';

export type AnySummary = CsafSummary | OpenEoxSummary | OpenVexSummary;

export function detectStandard(doc: unknown): AutoStandard | 'unknown' {
  if (isCsafDocument(doc)) return 'csaf-2.0';
  if (isOpenVexDocument(doc)) return 'openvex-0.2.0';
  if (isOpenEoxDocument(doc)) return 'openeox-1.0';
  return 'unknown';
}

export function validateDocument(
  rawInput: string,
  options: ValidateOptions = {},
): ValidationResult<AnySummary> {
  const start = performance.now();
  const parsed = parseSafeJson(rawInput, options);
  const diagnostics: Diagnostic[] = parsed.diagnostics.map((d) => ({ ...d }));

  let standard: AutoStandard | 'unknown' = options.standard ?? 'unknown';
  let summary: AnySummary | undefined;

  if (parsed.ok) {
    if (!options.standard) {
      standard = detectStandard(parsed.value);
    }

    if (standard === 'unknown') {
      diagnostics.push({
        code: 'ENGINE_UNKNOWN_STANDARD',
        severity: 'error',
        standard: 'safe-json',
        pointer: '',
        line: 1,
        column: 1,
        message:
          'Could not auto-detect advisory standard. Expected OASIS CSAF 2.0 (document.csaf_version), OpenVEX 0.2.0 (@context containing "openvex"), or OASIS OpenEoX 1.0 (spec_version + records).',
      });
    } else {
      const outcome =
        standard === 'csaf-2.0'
          ? validateCsaf(parsed.value)
          : standard === 'openvex-0.2.0'
            ? validateOpenVex(parsed.value)
            : validateOpenEox(parsed.value, options.asOf);

      // Enrich semantic diagnostics with exact source line/column from the lexer.
      for (const d of outcome.diagnostics) {
        const loc = parsed.locations.get(d.pointer);
        if (loc && d.line === undefined) {
          diagnostics.push({ ...d, line: loc.line, column: loc.column });
        } else {
          diagnostics.push(d);
        }
      }
      summary = outcome.summary;
    }
  }

  let errorCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  for (const d of diagnostics) {
    if (d.severity === 'error') errorCount++;
    else if (d.severity === 'warning') warningCount++;
    else infoCount++;
  }

  const durationMs = Number((performance.now() - start).toFixed(3));
  const stats = {
    bytes: parsed.bytes,
    maxDepthObserved: parsed.maxDepthObserved,
    nodeCount: parsed.nodeCount,
    errorCount,
    warningCount,
    infoCount,
    durationMs,
  };

  return {
    ok: errorCount === 0,
    standard,
    diagnostics,
    stats,
    ...(summary !== undefined ? { summary } : {}),
  };
}

export { parseSafeJson } from './safe-json.js';
export { parseRfc3339, isLeapYear, daysInMonth, wholeDaysBetween } from './datetime.js';
export { parseSemVer, compareSemVer } from '../standards/semver.js';
export { parsePurl } from '../standards/purl.js';
export { parseCvssVector, cvss31RoundUp, severityFromScore } from '../standards/cvss.js';
export { validateCsaf, isCsafDocument } from '../standards/csaf.js';
export { validateOpenEox, isOpenEoxDocument } from '../standards/openeox.js';
export { validateOpenVex, isOpenVexDocument } from '../standards/openvex.js';
export { reconcileDocuments } from './reconcile.js';
export * from './types.js';
