/**
 * OpenVEX v0.2.0 structural and semantic validator.
 * Enforces mandatory justification/impact_statement on `not_affected`
 * and mandatory action_statement on `affected` statements.
 */

import { parseRfc3339 } from '../core/datetime.js';
import {
  joinPointer,
  type Diagnostic,
  type NormalizedFinding,
  type VulnerabilityStatus,
} from '../core/types.js';
import { parsePurl } from './purl.js';

export interface OpenVexSummary {
  readonly id: string;
  readonly author: string;
  readonly statementCount: number;
  readonly findings: readonly NormalizedFinding[];
}

const VALID_STATUSES = new Set<VulnerabilityStatus>([
  'not_affected',
  'affected',
  'fixed',
  'under_investigation',
]);

const VALID_JUSTIFICATIONS = new Set([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
]);

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asNonEmptyString(v: unknown): string | null {
  return typeof v === 'string' && v.trim().length > 0 ? v : null;
}

export function isOpenVexDocument(doc: unknown): boolean {
  if (!isRecord(doc)) return false;
  const ctx = doc['@context'];
  return typeof ctx === 'string' && ctx.includes('openvex');
}

export function validateOpenVex(doc: unknown): {
  readonly diagnostics: readonly Diagnostic[];
  readonly summary?: OpenVexSummary;
} {
  const diagnostics: Diagnostic[] = [];
  const push = (
    severity: Diagnostic['severity'],
    code: string,
    pointer: string,
    message: string,
  ): void => {
    diagnostics.push({ code, severity, standard: 'openvex-0.2.0', pointer, message });
  };

  if (!isRecord(doc)) {
    push('error', 'OPENVEX_ROOT_NOT_OBJECT', '', 'OpenVEX root value must be a JSON object.');
    return { diagnostics };
  }

  const ctx = asNonEmptyString(doc['@context']);
  if (!ctx || !ctx.includes('openvex')) {
    push('error', 'OPENVEX_INVALID_CONTEXT', '/@context', 'Expected OpenVEX @context URI.');
  }

  const id = asNonEmptyString(doc['@id']) ?? '';
  if (!id) {
    push('error', 'OPENVEX_MISSING_ID', '/@id', 'Missing required @id field.');
  }

  const author = asNonEmptyString(doc['author']) ?? '';
  if (!author) {
    push('error', 'OPENVEX_MISSING_AUTHOR', '/author', 'Missing required author field.');
  }

  const ts = asNonEmptyString(doc['timestamp']);
  if (!ts) {
    push('error', 'OPENVEX_MISSING_TIMESTAMP', '/timestamp', 'Missing required timestamp field.');
  } else {
    const parsed = parseRfc3339(ts);
    if (!parsed.ok) push('error', parsed.code, '/timestamp', parsed.message);
  }

  const statements = doc['statements'];
  if (!Array.isArray(statements) || statements.length === 0) {
    push('error', 'OPENVEX_EMPTY_STATEMENTS', '/statements', 'OpenVEX document must contain a non-empty statements array.');
    return { diagnostics };
  }

  const findings: NormalizedFinding[] = [];
  for (let i = 0; i < statements.length; i++) {
    const sPtr = joinPointer('/statements', i);
    const st = statements[i];
    if (!isRecord(st)) {
      push('error', 'OPENVEX_INVALID_STATEMENT', sPtr, 'Statement entry must be an object.');
      continue;
    }

    const vulnObj = st['vulnerability'];
    let vulnId = '';
    if (isRecord(vulnObj)) {
      vulnId = asNonEmptyString(vulnObj['name']) ?? asNonEmptyString(vulnObj['@id']) ?? '';
    } else if (typeof vulnObj === 'string') {
      vulnId = vulnObj.trim();
    }
    if (!vulnId) {
      push('error', 'OPENVEX_MISSING_VULNERABILITY', joinPointer(sPtr, 'vulnerability'), 'Statement missing vulnerability name or @id.');
      vulnId = `stmt-${i}`;
    }

    const status = asNonEmptyString(st['status']) as VulnerabilityStatus | null;
    if (!status || !VALID_STATUSES.has(status)) {
      push(
        'error',
        'OPENVEX_INVALID_STATUS',
        joinPointer(sPtr, 'status'),
        `Invalid OpenVEX status: ${JSON.stringify(st['status'])}.`,
      );
      continue;
    }

    const justification = asNonEmptyString(st['justification']) ?? undefined;
    const impact = asNonEmptyString(st['impact_statement']) ?? undefined;
    const action = asNonEmptyString(st['action_statement']) ?? undefined;

    if (status === 'not_affected') {
      if (justification && !VALID_JUSTIFICATIONS.has(justification)) {
        push(
          'error',
          'OPENVEX_INVALID_JUSTIFICATION',
          joinPointer(sPtr, 'justification'),
          `Unknown OpenVEX justification "${justification}".`,
        );
      }
      if (!justification && !impact) {
        push(
          'error',
          'OPENVEX_MISSING_JUSTIFICATION',
          sPtr,
          `Statement "${vulnId}" with status "not_affected" requires justification or impact_statement.`,
        );
      }
    }

    if (status === 'affected' && !action) {
      push(
        'warning',
        'OPENVEX_MISSING_ACTION',
        sPtr,
        `Statement "${vulnId}" with status "affected" should include action_statement.`,
      );
    }

    const prods = st['products'];
    if (!Array.isArray(prods) || prods.length === 0) {
      push('error', 'OPENVEX_MISSING_PRODUCTS', joinPointer(sPtr, 'products'), 'Statement must specify at least one product.');
      continue;
    }

    for (let pIdx = 0; pIdx < prods.length; pIdx++) {
      const pPtr = joinPointer(joinPointer(sPtr, 'products'), pIdx);
      const p = prods[pIdx];
      let productKey = '';
      let productDisplay = '';
      if (isRecord(p)) {
        const rawId = asNonEmptyString(p['@id']) ?? '';
        const purlAttr =
          isRecord(p['identifiers']) && typeof p['identifiers']['purl'] === 'string'
            ? p['identifiers']['purl']
            : rawId.startsWith('pkg:')
              ? rawId
              : '';
        if (purlAttr) {
          const parsedPurl = parsePurl(purlAttr);
          if (!parsedPurl.ok) {
            push('error', parsedPurl.code, pPtr, parsedPurl.message);
            productKey = purlAttr;
          } else {
            productKey = parsedPurl.value.canonical;
          }
        } else {
          productKey = rawId;
        }
        productDisplay = rawId || productKey;
      } else if (typeof p === 'string' && p.trim().length > 0) {
        if (p.startsWith('pkg:')) {
          const parsedPurl = parsePurl(p);
          if (!parsedPurl.ok) {
            push('error', parsedPurl.code, pPtr, parsedPurl.message);
            productKey = p;
          } else {
            productKey = parsedPurl.value.canonical;
          }
        } else {
          productKey = p;
        }
        productDisplay = p;
      }

      if (!productKey) {
        push('error', 'OPENVEX_INVALID_PRODUCT', pPtr, 'Product entry must be a non-empty string or object with @id.');
        continue;
      }

      findings.push({
        sourceStandard: 'openvex-0.2.0',
        sourceId: id || 'openvex-doc',
        vulnerabilityId: vulnId,
        productKey,
        productDisplay: productDisplay || productKey,
        status,
        ...(justification ? { justification } : {}),
        ...(action ? { actionStatement: action } : {}),
      });
    }
  }

  return {
    diagnostics,
    summary: {
      id,
      author,
      statementCount: statements.length,
      findings,
    },
  };
}
