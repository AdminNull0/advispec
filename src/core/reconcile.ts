/**
 * Deterministic cross-standard reconciler.
 *
 * Merges findings from OASIS CSAF 2.0, OpenVEX 0.2.0, and OASIS OpenEoX 1.0
 * documents keyed by canonical Package URL (or product ID) and flags:
 *  - RECONCILE_STATUS_CONFLICT: two documents disagree on whether a product
 *    is affected vs not_affected/fixed for the same vulnerability.
 *  - RECONCILE_EOL_ACTIVE_EXPOSURE: an affected product is simultaneously
 *    past End-of-Life or End-of-Security-Support according to OpenEoX.
 */

import {
  type Diagnostic,
  type NormalizedFinding,
  type ProductLifecycleEvaluation,
  type ReconciliationConflict,
  type ReconciliationReport,
  type ValidateOptions,
} from './types.js';
import { validateDocument } from './engine.js';
import type { CsafSummary } from '../standards/csaf.js';
import type { OpenEoxSummary } from '../standards/openeox.js';
import type { OpenVexSummary } from '../standards/openvex.js';

export function reconcileDocuments(
  rawDocuments: readonly string[],
  options: ValidateOptions = {},
): ReconciliationReport {
  const asOf = options.asOf ?? new Date().toISOString();
  const diagnostics: Diagnostic[] = [];
  const findings: NormalizedFinding[] = [];
  const lifecycleMap = new Map<string, ProductLifecycleEvaluation>();

  for (let i = 0; i < rawDocuments.length; i++) {
    const res = validateDocument(rawDocuments[i]!, { ...options, asOf });
    for (const d of res.diagnostics) {
      diagnostics.push({
        ...d,
        pointer: d.pointer ? `/documents/${i}${d.pointer}` : `/documents/${i}`,
      });
    }
    if (res.standard === 'csaf-2.0' && res.summary) {
      const s = res.summary as CsafSummary;
      findings.push(...s.findings);
    } else if (res.standard === 'openvex-0.2.0' && res.summary) {
      const s = res.summary as OpenVexSummary;
      findings.push(...s.findings);
    } else if (res.standard === 'openeox-1.0' && res.summary) {
      const s = res.summary as OpenEoxSummary;
      for (const ev of s.evaluations) {
        lifecycleMap.set(ev.productId, ev);
      }
    }
  }

  // Group findings by (vulnerabilityId, productKey).
  const grouped = new Map<string, NormalizedFinding[]>();
  for (const f of findings) {
    const key = `${f.vulnerabilityId}::${f.productKey}`;
    const list = grouped.get(key) ?? [];
    list.push(f);
    grouped.set(key, list);
  }

  const conflicts: ReconciliationConflict[] = [];
  let eolExposureCount = 0;

  for (const [, list] of [...grouped.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const first = list[0]!;
    const statuses = new Set(list.map((f) => f.status));
    const sources = [...new Set(list.map((f) => `${f.sourceStandard}:${f.sourceId}`))].sort();

    // Contradiction: affected vs not_affected/fixed
    if (statuses.has('affected') && (statuses.has('not_affected') || statuses.has('fixed'))) {
      conflicts.push({
        code: 'RECONCILE_STATUS_CONFLICT',
        severity: 'error',
        vulnerabilityId: first.vulnerabilityId,
        productKey: first.productKey,
        sources,
        message: `Contradictory vulnerability status for "${first.vulnerabilityId}" on "${first.productKey}": ${[...statuses].sort().join(' vs ')}.`,
      });
    } else if (statuses.has('fixed') && statuses.has('not_affected')) {
      conflicts.push({
        code: 'RECONCILE_STATUS_DIVERGENCE',
        severity: 'warning',
        vulnerabilityId: first.vulnerabilityId,
        productKey: first.productKey,
        sources,
        message: `Divergent remediation claims for "${first.vulnerabilityId}" on "${first.productKey}": fixed vs not_affected.`,
      });
    }

    // EoL risk escalation when an affected product is past EoSS or EoL
    const lc = lifecycleMap.get(first.productKey);
    if (lc && statuses.has('affected') && (lc.state === 'end-of-life' || lc.state === 'end-of-security-support')) {
      eolExposureCount++;
      conflicts.push({
        code: 'RECONCILE_EOL_ACTIVE_EXPOSURE',
        severity: 'error',
        vulnerabilityId: first.vulnerabilityId,
        productKey: first.productKey,
        sources: [...sources, `openeox-1.0:${lc.productId}`].sort(),
        message: `Active vulnerability "${first.vulnerabilityId}" affects "${first.productKey}", which is in "${lc.state}" state as of ${asOf} (no vendor patches expected).`,
      });
    }
  }

  const hasError =
    diagnostics.some((d) => d.severity === 'error') ||
    conflicts.some((c) => c.severity === 'error');

  return {
    ok: !hasError,
    asOf,
    documentsValidated: rawDocuments.length,
    findingsCount: findings.length,
    conflictCount: conflicts.length,
    eolExposureCount,
    findings,
    lifecycleByProduct: [...lifecycleMap.values()].sort((a, b) => a.productId.localeCompare(b.productId)),
    conflicts,
    diagnostics,
  };
}
