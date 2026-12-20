/**
 * OASIS OpenEoX 1.0 validator and deterministic `as-of` lifecycle evaluator.
 *
 * Enforces chronological invariants that catch corrupted vendor EoL feeds:
 *   GA <= EoS <= EoSS <= EoL
 * and evaluates exact UTC lifecycle state against a caller-supplied timestamp.
 */

import { parseRfc3339, wholeDaysBetween } from '../core/datetime.js';
import {
  joinPointer,
  type Diagnostic,
  type LifecycleState,
  type ProductLifecycleEvaluation,
} from '../core/types.js';
import { parsePurl } from './purl.js';

export interface OpenEoxSummary {
  readonly specVersion: string;
  readonly asOf: string;
  readonly recordCount: number;
  readonly evaluations: readonly ProductLifecycleEvaluation[];
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asNonEmptyString(v: unknown): string | null {
  return typeof v === 'string' && v.trim().length > 0 ? v : null;
}

export function isOpenEoxDocument(doc: unknown): boolean {
  if (!isRecord(doc)) return false;
  return Array.isArray(doc['records']) && (typeof doc['spec_version'] === 'string' || doc['eox_version'] !== undefined);
}

export function validateOpenEox(doc: unknown, asOfInput?: string): {
  readonly diagnostics: readonly Diagnostic[];
  readonly summary?: OpenEoxSummary;
} {
  const diagnostics: Diagnostic[] = [];
  const push = (
    severity: Diagnostic['severity'],
    code: string,
    pointer: string,
    message: string,
  ): void => {
    diagnostics.push({ code, severity, standard: 'openeox-1.0', pointer, message });
  };

  const effectiveAsOf = asOfInput ?? new Date().toISOString();
  const parsedAsOf = parseRfc3339(effectiveAsOf);
  if (!parsedAsOf.ok) {
    push('error', 'OPENEOX_INVALID_AS_OF', '', `Invalid reference asOf timestamp: ${parsedAsOf.message}`);
    return { diagnostics };
  }
  const asOfMs = parsedAsOf.value.epochMs;

  if (!isRecord(doc)) {
    push('error', 'OPENEOX_ROOT_NOT_OBJECT', '', 'OpenEoX root value must be a JSON object.');
    return { diagnostics };
  }

  const specVersion = asNonEmptyString(doc['spec_version']) ?? asNonEmptyString(doc['eox_version']) ?? '';
  if (!specVersion) {
    push('error', 'OPENEOX_MISSING_SPEC_VERSION', '/spec_version', 'Missing required spec_version (e.g. "1.0").');
  }

  const records = doc['records'];
  if (!Array.isArray(records) || records.length === 0) {
    push('error', 'OPENEOX_EMPTY_RECORDS', '/records', 'OpenEoX document must contain a non-empty "records" array.');
    return { diagnostics };
  }

  const seenIds = new Set<string>();
  const evaluations: ProductLifecycleEvaluation[] = [];

  const checkDate = (
    obj: Record<string, unknown>,
    field: string,
    ptr: string,
  ): { raw?: string; ms?: number } => {
    const val = obj[field];
    if (val === undefined || val === null) return {};
    if (typeof val !== 'string') {
      push('error', 'OPENEOX_INVALID_DATE_TYPE', joinPointer(ptr, field), `${field} must be an RFC 3339 string.`);
      return {};
    }
    const parsed = parseRfc3339(val);
    if (!parsed.ok) {
      push('error', parsed.code, joinPointer(ptr, field), parsed.message);
      return {};
    }
    return { raw: val, ms: parsed.value.epochMs };
  };

  for (let i = 0; i < records.length; i++) {
    const rPtr = joinPointer('/records', i);
    const rec = records[i];
    if (!isRecord(rec)) {
      push('error', 'OPENEOX_INVALID_RECORD', rPtr, 'Record entry must be an object.');
      continue;
    }

    const productObj = isRecord(rec['product']) ? rec['product'] : rec;
    let productId = asNonEmptyString(productObj['product_id']) ?? asNonEmptyString(rec['id']) ?? '';
    const name = asNonEmptyString(productObj['name']) ?? productId;

    if (!productId) {
      push('error', 'OPENEOX_MISSING_PRODUCT_ID', joinPointer(rPtr, 'product_id'), 'Record is missing product_id.');
      productId = `record-${i}`;
    } else if (seenIds.has(productId)) {
      push('error', 'OPENEOX_DUPLICATE_PRODUCT_ID', joinPointer(rPtr, 'product_id'), `Duplicate OpenEoX product_id "${productId}".`);
    } else {
      seenIds.add(productId);
    }

    // Optional PURL canonicalization
    let purlCanonical: string | undefined;
    if (productObj['purl'] !== undefined) {
      if (typeof productObj['purl'] !== 'string') {
        push('error', 'OPENEOX_INVALID_PURL', joinPointer(rPtr, 'purl'), 'purl must be a string.');
      } else {
        const p = parsePurl(productObj['purl']);
        if (!p.ok) {
          push('error', p.code, joinPointer(rPtr, 'purl'), p.message);
        } else {
          purlCanonical = p.value.canonical;
        }
      }
    }

    const datesContainer = isRecord(rec['dates']) ? rec['dates'] : rec;
    const datesPtr = isRecord(rec['dates']) ? joinPointer(rPtr, 'dates') : rPtr;

    const ga = checkDate(datesContainer, 'general_availability', datesPtr);
    const eos = checkDate(datesContainer, 'end_of_sales', datesPtr);
    const eoss = checkDate(datesContainer, 'end_of_security_support', datesPtr);
    const eol = checkDate(datesContainer, 'end_of_life', datesPtr);

    // Chronological ordering invariants
    const ordered: Array<{ label: string; ms: number; field: string }> = [];
    if (ga.ms !== undefined) ordered.push({ label: 'GA', ms: ga.ms, field: 'general_availability' });
    if (eos.ms !== undefined) ordered.push({ label: 'EoS', ms: eos.ms, field: 'end_of_sales' });
    if (eoss.ms !== undefined) ordered.push({ label: 'EoSS', ms: eoss.ms, field: 'end_of_security_support' });
    if (eol.ms !== undefined) ordered.push({ label: 'EoL', ms: eol.ms, field: 'end_of_life' });

    for (let j = 1; j < ordered.length; j++) {
      const prev = ordered[j - 1]!;
      const curr = ordered[j]!;
      if (curr.ms < prev.ms) {
        push(
          'error',
          'OPENEOX_DATE_ORDER_VIOLATION',
          joinPointer(datesPtr, curr.field),
          `Lifecycle invariant violated for "${productId}": ${curr.label} precedes ${prev.label}.`,
        );
      }
    }

    // Deterministic lifecycle classification at `asOfMs`
    let state: LifecycleState = 'unknown';
    if (ordered.length > 0) {
      if (eol.ms !== undefined && asOfMs >= eol.ms) state = 'end-of-life';
      else if (eoss.ms !== undefined && asOfMs >= eoss.ms) state = 'end-of-security-support';
      else if (eos.ms !== undefined && asOfMs >= eos.ms) state = 'end-of-sales';
      else if (ga.ms !== undefined && asOfMs >= ga.ms) state = 'general-availability';
      else if (ga.ms !== undefined && asOfMs < ga.ms) state = 'pre-release';
      else state = 'general-availability';
    }

    evaluations.push({
      productId: purlCanonical ?? productId,
      name,
      state,
      asOf: effectiveAsOf,
      ...(ga.raw !== undefined ? { gaDate: ga.raw } : {}),
      ...(eos.raw !== undefined ? { eosDate: eos.raw } : {}),
      ...(eoss.raw !== undefined ? { eossDate: eoss.raw } : {}),
      ...(eol.raw !== undefined ? { eolDate: eol.raw } : {}),
      ...(eol.ms !== undefined ? { daysUntilEol: wholeDaysBetween(asOfMs, eol.ms) } : {}),
      ...(eoss.ms !== undefined ? { daysUntilEoss: wholeDaysBetween(asOfMs, eoss.ms) } : {}),
    });
  }

  return {
    diagnostics,
    summary: {
      specVersion: specVersion || 'unknown',
      asOf: effectiveAsOf,
      recordCount: records.length,
      evaluations,
    },
  };
}
