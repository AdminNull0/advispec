/**
 * OASIS CSAF 2.0 structural and semantic validator.
 *
 * Beyond shallow JSON schema checking, this enforces the cross-reference
 * invariants that catch real advisory authoring bugs and spoofing:
 *  - tracking.status / version / revision_history monotonicity
 *  - unique product_id definitions across branches and full_product_names
 *  - zero dangling product_id references in relationships & vulnerabilities
 *  - acyclic product_tree relationships (DFS cycle check)
 *  - contradictory vulnerability product_status membership
 *    (e.g., same product listed as both known_affected and known_not_affected/fixed)
 *  - embedded PURL and CVSS 3.1 / 4.0 vector validation with score mismatch detection
 */

import { parseRfc3339 } from '../core/datetime.js';
import {
  joinPointer,
  type Diagnostic,
  type NormalizedFinding,
  type VulnerabilityStatus,
} from '../core/types.js';
import { parseCvssVector } from './cvss.js';
import { parsePurl } from './purl.js';

export interface CsafSummary {
  readonly trackingId: string;
  readonly category: string;
  readonly title: string;
  readonly productCount: number;
  readonly vulnerabilityCount: number;
  readonly findings: readonly NormalizedFinding[];
}

const VALID_CATEGORIES = new Set([
  'csaf_base',
  'csaf_security_incident_response',
  'csaf_informational_advisory',
  'csaf_security_advisory',
  'csaf_vex',
]);

const VALID_TRACKING_STATUS = new Set(['draft', 'final', 'interim']);
const VALID_PUBLISHER_CAT = new Set(['coordinator', 'discoverer', 'other', 'translator', 'user', 'vendor']);
const VALID_BRANCH_CAT = new Set([
  'architecture',
  'host_name',
  'language',
  'legacy',
  'patch_level',
  'product_family',
  'product_name',
  'product_version',
  'product_version_range',
  'service_pack',
  'vendor',
]);
const VALID_REL_CAT = new Set([
  'default_component_of',
  'external_component_of',
  'installed_on',
  'installed_with',
  'optional_component_of',
]);
const VALID_FLAG_LABELS = new Set([
  'component_not_present',
  'inline_mitigations_already_exist',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_not_present',
]);

const STATUS_MAP: ReadonlyArray<readonly [string, VulnerabilityStatus]> = [
  ['known_affected', 'affected'],
  ['first_affected', 'affected'],
  ['last_affected', 'affected'],
  ['known_not_affected', 'not_affected'],
  ['fixed', 'fixed'],
  ['first_fixed', 'fixed'],
  ['under_investigation', 'under_investigation'],
];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asNonEmptyString(v: unknown): string | null {
  return typeof v === 'string' && v.trim().length > 0 ? v : null;
}

export function isCsafDocument(doc: unknown): boolean {
  if (!isRecord(doc)) return false;
  const d = doc['document'];
  return isRecord(d) && typeof d['csaf_version'] === 'string' && d['csaf_version'].startsWith('2.');
}

export function validateCsaf(doc: unknown): {
  readonly diagnostics: readonly Diagnostic[];
  readonly summary?: CsafSummary;
} {
  const diagnostics: Diagnostic[] = [];
  const push = (
    severity: Diagnostic['severity'],
    code: string,
    pointer: string,
    message: string,
  ): void => {
    diagnostics.push({ code, severity, standard: 'csaf-2.0', pointer, message });
  };

  if (!isRecord(doc)) {
    push('error', 'CSAF_ROOT_NOT_OBJECT', '', 'CSAF 2.0 root value must be a JSON object.');
    return { diagnostics };
  }

  const docObj = doc['document'];
  if (!isRecord(docObj)) {
    push('error', 'CSAF_MISSING_DOCUMENT', '/document', 'Missing required "document" object.');
    return { diagnostics };
  }

  const csafVersion = docObj['csaf_version'];
  if (csafVersion !== '2.0') {
    push(
      'error',
      'CSAF_UNSUPPORTED_VERSION',
      '/document/csaf_version',
      `Expected csaf_version "2.0", got ${JSON.stringify(csafVersion)}.`,
    );
  }

  const category = asNonEmptyString(docObj['category']);
  if (!category) {
    push('error', 'CSAF_MISSING_CATEGORY', '/document/category', 'Missing required document.category.');
  } else if (!VALID_CATEGORIES.has(category)) {
    push(
      'warning',
      'CSAF_CUSTOM_CATEGORY',
      '/document/category',
      `Category "${category}" is not a standard CSAF 2.0 profile.`,
    );
  }

  const title = asNonEmptyString(docObj['title']);
  if (!title) {
    push('error', 'CSAF_MISSING_TITLE', '/document/title', 'Missing required non-empty document.title.');
  }

  // Publisher
  const publisher = docObj['publisher'];
  if (!isRecord(publisher)) {
    push('error', 'CSAF_MISSING_PUBLISHER', '/document/publisher', 'Missing required document.publisher object.');
  } else {
    const pCat = asNonEmptyString(publisher['category']);
    if (!pCat || !VALID_PUBLISHER_CAT.has(pCat)) {
      push(
        'error',
        'CSAF_INVALID_PUBLISHER_CATEGORY',
        '/document/publisher/category',
        `Invalid publisher.category: ${JSON.stringify(publisher['category'])}.`,
      );
    }
    if (!asNonEmptyString(publisher['name'])) {
      push('error', 'CSAF_MISSING_PUBLISHER_NAME', '/document/publisher/name', 'Missing publisher.name.');
    }
    const ns = asNonEmptyString(publisher['namespace']);
    if (!ns) {
      push('error', 'CSAF_MISSING_PUBLISHER_NAMESPACE', '/document/publisher/namespace', 'Missing publisher.namespace.');
    } else {
      try {
        const parsed = new URL(ns);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
          push('error', 'CSAF_INVALID_NAMESPACE_URL', '/document/publisher/namespace', `Publisher namespace must be http(s) URI: "${ns}".`);
        }
      } catch {
        push('error', 'CSAF_INVALID_NAMESPACE_URL', '/document/publisher/namespace', `Invalid publisher namespace URI: "${ns}".`);
      }
    }
  }

  // Tracking & revision history monotonicity
  let trackingId = '';
  const tracking = docObj['tracking'];
  if (!isRecord(tracking)) {
    push('error', 'CSAF_MISSING_TRACKING', '/document/tracking', 'Missing required document.tracking object.');
  } else {
    trackingId = asNonEmptyString(tracking['id']) ?? '';
    if (!trackingId) {
      push('error', 'CSAF_MISSING_TRACKING_ID', '/document/tracking/id', 'Missing required document.tracking.id.');
    }

    const status = asNonEmptyString(tracking['status']);
    if (!status || !VALID_TRACKING_STATUS.has(status)) {
      push(
        'error',
        'CSAF_INVALID_TRACKING_STATUS',
        '/document/tracking/status',
        `tracking.status must be one of draft|final|interim, got ${JSON.stringify(tracking['status'])}.`,
      );
    }

    const initDateStr = asNonEmptyString(tracking['initial_release_date']);
    const currDateStr = asNonEmptyString(tracking['current_release_date']);
    const initDate = initDateStr ? parseRfc3339(initDateStr) : null;
    const currDate = currDateStr ? parseRfc3339(currDateStr) : null;

    if (!initDate) {
      push('error', 'CSAF_MISSING_INIT_DATE', '/document/tracking/initial_release_date', 'Missing tracking.initial_release_date.');
    } else if (!initDate.ok) {
      push('error', initDate.code, '/document/tracking/initial_release_date', initDate.message);
    }

    if (!currDate) {
      push('error', 'CSAF_MISSING_CURRENT_DATE', '/document/tracking/current_release_date', 'Missing tracking.current_release_date.');
    } else if (!currDate.ok) {
      push('error', currDate.code, '/document/tracking/current_release_date', currDate.message);
    }

    if (initDate?.ok && currDate?.ok && currDate.value.epochMs < initDate.value.epochMs) {
      push(
        'error',
        'CSAF_DATE_INVERSION',
        '/document/tracking/current_release_date',
        `current_release_date (${currDateStr}) precedes initial_release_date (${initDateStr}).`,
      );
    }

    const revHistory = tracking['revision_history'];
    if (!Array.isArray(revHistory) || revHistory.length === 0) {
      push('error', 'CSAF_EMPTY_REVISION_HISTORY', '/document/tracking/revision_history', 'tracking.revision_history must be a non-empty array.');
    } else {
      let prevEpoch = -Infinity;
      const seenRevNumbers = new Set<string>();
      for (let i = 0; i < revHistory.length; i++) {
        const revPtr = joinPointer('/document/tracking/revision_history', i);
        const rev = revHistory[i];
        if (!isRecord(rev)) {
          push('error', 'CSAF_INVALID_REVISION', revPtr, 'Revision history entry must be an object.');
          continue;
        }
        const num = asNonEmptyString(rev['number']);
        if (!num) {
          push('error', 'CSAF_MISSING_REVISION_NUMBER', joinPointer(revPtr, 'number'), 'Revision entry missing number.');
        } else if (seenRevNumbers.has(num)) {
          push('error', 'CSAF_DUPLICATE_REVISION_NUMBER', joinPointer(revPtr, 'number'), `Duplicate revision number "${num}".`);
        } else {
          seenRevNumbers.add(num);
        }
        if (!asNonEmptyString(rev['summary'])) {
          push('error', 'CSAF_MISSING_REVISION_SUMMARY', joinPointer(revPtr, 'summary'), 'Revision entry missing summary.');
        }
        const dStr = asNonEmptyString(rev['date']);
        if (!dStr) {
          push('error', 'CSAF_MISSING_REVISION_DATE', joinPointer(revPtr, 'date'), 'Revision entry missing date.');
        } else {
          const parsed = parseRfc3339(dStr);
          if (!parsed.ok) {
            push('error', parsed.code, joinPointer(revPtr, 'date'), parsed.message);
          } else {
            if (parsed.value.epochMs < prevEpoch) {
              push(
                'warning',
                'CSAF_REVISION_DATE_OUT_OF_ORDER',
                joinPointer(revPtr, 'date'),
                `Revision date "${dStr}" is earlier than a preceding entry.`,
              );
            }
            if (parsed.value.epochMs > prevEpoch) prevEpoch = parsed.value.epochMs;
          }
        }
      }
    }
  }

  // Product tree ID registry
  interface ProductInfo {
    readonly id: string;
    readonly name: string;
    readonly purl?: string;
    readonly definedAt: string;
  }
  const products = new Map<string, ProductInfo>();
  const adj = new Map<string, string[]>();

  const registerProduct = (fpn: unknown, ptr: string): void => {
    if (!isRecord(fpn)) {
      push('error', 'CSAF_INVALID_PRODUCT', ptr, 'full_product_name must be an object.');
      return;
    }
    const id = asNonEmptyString(fpn['product_id']);
    const name = asNonEmptyString(fpn['name']);
    if (!id) {
      push('error', 'CSAF_MISSING_PRODUCT_ID', joinPointer(ptr, 'product_id'), 'Missing product_id.');
      return;
    }
    if (!name) {
      push('error', 'CSAF_MISSING_PRODUCT_NAME', joinPointer(ptr, 'name'), `Product "${id}" is missing name.`);
    }
    if (products.has(id)) {
      push(
        'error',
        'CSAF_DUPLICATE_PRODUCT_ID',
        joinPointer(ptr, 'product_id'),
        `Duplicate product_id "${id}" (previously defined at ${products.get(id)!.definedAt}).`,
      );
      return;
    }

    let purlCanonical: string | undefined;
    const helper = fpn['product_identification_helper'];
    if (isRecord(helper) && helper['purl'] !== undefined) {
      if (typeof helper['purl'] !== 'string') {
        push('error', 'CSAF_INVALID_PURL', joinPointer(joinPointer(ptr, 'product_identification_helper'), 'purl'), 'Helper purl must be a string.');
      } else {
        const parsed = parsePurl(helper['purl']);
        if (!parsed.ok) {
          push('error', parsed.code, joinPointer(joinPointer(ptr, 'product_identification_helper'), 'purl'), parsed.message);
        } else {
          purlCanonical = parsed.value.canonical;
        }
      }
    }

    products.set(id, {
      id,
      name: name ?? id,
      ...(purlCanonical !== undefined ? { purl: purlCanonical } : {}),
      definedAt: ptr,
    });
  };

  const walkBranch = (branch: unknown, ptr: string): void => {
    if (!isRecord(branch)) {
      push('error', 'CSAF_INVALID_BRANCH', ptr, 'Branch entry must be an object.');
      return;
    }
    const bCat = asNonEmptyString(branch['category']);
    if (!bCat || !VALID_BRANCH_CAT.has(bCat)) {
      push('error', 'CSAF_INVALID_BRANCH_CATEGORY', joinPointer(ptr, 'category'), `Invalid branch.category: ${JSON.stringify(branch['category'])}.`);
    }
    if (!asNonEmptyString(branch['name'])) {
      push('error', 'CSAF_MISSING_BRANCH_NAME', joinPointer(ptr, 'name'), 'Branch missing non-empty name.');
    }
    if (branch['product'] !== undefined) {
      registerProduct(branch['product'], joinPointer(ptr, 'product'));
    }
    const children = branch['branches'];
    if (children !== undefined) {
      if (!Array.isArray(children)) {
        push('error', 'CSAF_INVALID_BRANCHES', joinPointer(ptr, 'branches'), 'branches must be an array.');
      } else {
        for (let i = 0; i < children.length; i++) {
          walkBranch(children[i], joinPointer(joinPointer(ptr, 'branches'), i));
        }
      }
    }
  };

  const tree = doc['product_tree'];
  if (tree !== undefined) {
    if (!isRecord(tree)) {
      push('error', 'CSAF_INVALID_PRODUCT_TREE', '/product_tree', 'product_tree must be an object.');
    } else {
      if (Array.isArray(tree['full_product_names'])) {
        for (let i = 0; i < tree['full_product_names'].length; i++) {
          registerProduct(tree['full_product_names'][i], joinPointer('/product_tree/full_product_names', i));
        }
      }
      if (Array.isArray(tree['branches'])) {
        for (let i = 0; i < tree['branches'].length; i++) {
          walkBranch(tree['branches'][i], joinPointer('/product_tree/branches', i));
        }
      }
      if (Array.isArray(tree['relationships'])) {
        for (let i = 0; i < tree['relationships'].length; i++) {
          const rPtr = joinPointer('/product_tree/relationships', i);
          const rel = tree['relationships'][i];
          if (!isRecord(rel)) {
            push('error', 'CSAF_INVALID_RELATIONSHIP', rPtr, 'Relationship entry must be an object.');
            continue;
          }
          const rCat = asNonEmptyString(rel['category']);
          if (!rCat || !VALID_REL_CAT.has(rCat)) {
            push('error', 'CSAF_INVALID_RELATIONSHIP_CATEGORY', joinPointer(rPtr, 'category'), `Invalid relationship.category: ${JSON.stringify(rel['category'])}.`);
          }
          registerProduct(rel['full_product_name'], joinPointer(rPtr, 'full_product_name'));
          const prodRef = asNonEmptyString(rel['product_reference']);
          const relRef = asNonEmptyString(rel['relates_to_product_reference']);
          if (!prodRef) {
            push('error', 'CSAF_MISSING_PRODUCT_REF', joinPointer(rPtr, 'product_reference'), 'Relationship missing product_reference.');
          } else if (!products.has(prodRef)) {
            push('error', 'CSAF_DANGLING_PRODUCT_REF', joinPointer(rPtr, 'product_reference'), `Dangling product_reference "${prodRef}".`);
          }
          if (!relRef) {
            push('error', 'CSAF_MISSING_RELATES_TO_REF', joinPointer(rPtr, 'relates_to_product_reference'), 'Relationship missing relates_to_product_reference.');
          } else if (!products.has(relRef)) {
            push('error', 'CSAF_DANGLING_PRODUCT_REF', joinPointer(rPtr, 'relates_to_product_reference'), `Dangling relates_to_product_reference "${relRef}".`);
          }
          if (prodRef && relRef) {
            if (prodRef === relRef) {
              push('error', 'CSAF_SELF_RELATIONSHIP_CYCLE', rPtr, `Relationship references itself ("${prodRef}").`);
            }
            const list = adj.get(prodRef) ?? [];
            list.push(relRef);
            adj.set(prodRef, list);
          }
        }
      }

      // Cycle detection over relationship graph (0=unvisited, 1=visiting, 2=done).
      const color = new Map<string, number>();
      const dfs = (node: string): void => {
        color.set(node, 1);
        for (const next of adj.get(node) ?? []) {
          const state = color.get(next) ?? 0;
          if (state === 1) {
            push('error', 'CSAF_RELATIONSHIP_CYCLE', '/product_tree/relationships', `Cycle detected in product_tree relationships involving "${node}" -> "${next}".`);
          } else if (state === 0) {
            dfs(next);
          }
        }
        color.set(node, 2);
      };
      for (const node of adj.keys()) {
        if ((color.get(node) ?? 0) === 0) dfs(node);
      }
    }
  }

  // Vulnerabilities
  const findings: NormalizedFinding[] = [];
  const vulns = doc['vulnerabilities'];
  if (vulns !== undefined && !Array.isArray(vulns)) {
    push('error', 'CSAF_INVALID_VULNERABILITIES', '/vulnerabilities', 'vulnerabilities must be an array.');
  }
  const vulnList = Array.isArray(vulns) ? vulns : [];

  for (let i = 0; i < vulnList.length; i++) {
    const vPtr = joinPointer('/vulnerabilities', i);
    const v = vulnList[i];
    if (!isRecord(v)) {
      push('error', 'CSAF_INVALID_VULNERABILITY', vPtr, 'Vulnerability entry must be an object.');
      continue;
    }

    const cve = asNonEmptyString(v['cve']);
    const vTitle = asNonEmptyString(v['title']);
    const vulnId = cve ?? vTitle ?? `vuln-${i}`;

    if (cve && !/^CVE-\d{4}-\d{4,}$/.test(cve)) {
      push('error', 'CSAF_INVALID_CVE_ID', joinPointer(vPtr, 'cve'), `Malformed CVE identifier "${cve}".`);
    }

    // Track per-product statuses to detect contradictions.
    const statusByProduct = new Map<string, Set<VulnerabilityStatus>>();
    const scoreByProduct = new Map<string, { score: number; severity: string }>();

    // Scores (CVSS 3.1 / 4.0)
    if (Array.isArray(v['scores'])) {
      for (let sIdx = 0; sIdx < v['scores'].length; sIdx++) {
        const sPtr = joinPointer(joinPointer(vPtr, 'scores'), sIdx);
        const scoreObj = v['scores'][sIdx];
        if (!isRecord(scoreObj)) {
          push('error', 'CSAF_INVALID_SCORE', sPtr, 'Score entry must be an object.');
          continue;
        }
        const sProds = Array.isArray(scoreObj['products']) ? scoreObj['products'] : [];
        if (sProds.length === 0) {
          push('error', 'CSAF_SCORE_MISSING_PRODUCTS', joinPointer(sPtr, 'products'), 'Score entry must list at least one product_id.');
        } else {
          for (let pIdx = 0; pIdx < sProds.length; pIdx++) {
            const pid = asNonEmptyString(sProds[pIdx]);
            if (!pid || !products.has(pid)) {
              push('error', 'CSAF_DANGLING_PRODUCT_REF', joinPointer(joinPointer(sPtr, 'products'), pIdx), `Dangling product_id "${String(sProds[pIdx])}" in score entry.`);
            }
          }
        }
        const cvssV3 = scoreObj['cvss_v3'];
        if (isRecord(cvssV3) && typeof cvssV3['vectorString'] === 'string') {
          const parsed = parseCvssVector(cvssV3['vectorString']);
          if (!parsed.ok) {
            push('error', parsed.code, joinPointer(joinPointer(sPtr, 'cvss_v3'), 'vectorString'), parsed.message);
          } else if (parsed.value.version === '3.1') {
            if (typeof cvssV3['baseScore'] === 'number' && Math.abs(cvssV3['baseScore'] - parsed.value.baseScore) > 0.001) {
              push(
                'error',
                'CSAF_CVSS_SCORE_MISMATCH',
                joinPointer(joinPointer(sPtr, 'cvss_v3'), 'baseScore'),
                `Declared CVSS baseScore ${cvssV3['baseScore']} disagrees with computed ${parsed.value.baseScore} from "${cvssV3['vectorString']}".`,
              );
            }
            for (const pid of sProds) {
              if (typeof pid === 'string') {
                scoreByProduct.set(pid, { score: parsed.value.baseScore, severity: parsed.value.severity });
              }
            }
          }
        }
        const cvssV4 = scoreObj['cvss_v4'];
        if (isRecord(cvssV4) && typeof cvssV4['vectorString'] === 'string') {
          const parsed = parseCvssVector(cvssV4['vectorString']);
          if (!parsed.ok) {
            push('error', parsed.code, joinPointer(joinPointer(sPtr, 'cvss_v4'), 'vectorString'), parsed.message);
          }
        }
      }
    }

    // Flags validation
    const flagByProduct = new Set<string>();
    if (Array.isArray(v['flags'])) {
      for (let fIdx = 0; fIdx < v['flags'].length; fIdx++) {
        const fPtr = joinPointer(joinPointer(vPtr, 'flags'), fIdx);
        const flag = v['flags'][fIdx];
        if (!isRecord(flag)) continue;
        const label = asNonEmptyString(flag['label']);
        if (!label || !VALID_FLAG_LABELS.has(label)) {
          push('error', 'CSAF_INVALID_FLAG_LABEL', joinPointer(fPtr, 'label'), `Invalid CSAF VEX flag label: ${JSON.stringify(flag['label'])}.`);
        }
        if (Array.isArray(flag['product_ids'])) {
          for (const pid of flag['product_ids']) {
            if (typeof pid !== 'string' || !products.has(pid)) {
              push('error', 'CSAF_DANGLING_PRODUCT_REF', joinPointer(fPtr, 'product_ids'), `Dangling product_id "${String(pid)}" in flag.`);
            } else {
              flagByProduct.add(pid);
            }
          }
        }
      }
    }

    // Product status
    const ps = v['product_status'];
    if (isRecord(ps)) {
      for (const [key, normalized] of STATUS_MAP) {
        const list = ps[key];
        if (list === undefined) continue;
        if (!Array.isArray(list)) {
          push('error', 'CSAF_INVALID_PRODUCT_STATUS_LIST', joinPointer(joinPointer(vPtr, 'product_status'), key), `product_status.${key} must be an array.`);
          continue;
        }
        for (let pIdx = 0; pIdx < list.length; pIdx++) {
          const pid = asNonEmptyString(list[pIdx]);
          const itemPtr = joinPointer(joinPointer(joinPointer(vPtr, 'product_status'), key), pIdx);
          if (!pid) {
            push('error', 'CSAF_INVALID_PRODUCT_REF', itemPtr, 'product_id reference must be a non-empty string.');
            continue;
          }
          if (!products.has(pid)) {
            push('error', 'CSAF_DANGLING_PRODUCT_REF', itemPtr, `Dangling product_id "${pid}" in product_status.${key}.`);
          }
          const set = statusByProduct.get(pid) ?? new Set<VulnerabilityStatus>();
          set.add(normalized);
          statusByProduct.set(pid, set);
        }
      }
    }

    // Check contradictions & emit normalized findings
    for (const [pid, statuses] of statusByProduct.entries()) {
      if (statuses.size > 1) {
        push(
          'error',
          'CSAF_CONTRADICTORY_STATUS',
          joinPointer(vPtr, 'product_status'),
          `Product "${pid}" has contradictory statuses in vulnerability "${vulnId}": ${[...statuses].sort().join(', ')}.`,
        );
      }
      if (statuses.has('not_affected') && category === 'csaf_vex' && !flagByProduct.has(pid)) {
        push(
          'warning',
          'CSAF_VEX_MISSING_JUSTIFICATION',
          vPtr,
          `CSAF VEX product "${pid}" is known_not_affected for "${vulnId}" without a justification flag or impact statement.`,
        );
      }

      const prod = products.get(pid);
      const score = scoreByProduct.get(pid);
      const primaryStatus = statuses.values().next().value ?? 'unknown';
      findings.push({
        sourceStandard: 'csaf-2.0',
        sourceId: trackingId || 'csaf-doc',
        vulnerabilityId: vulnId,
        productKey: prod?.purl ?? pid,
        productDisplay: prod?.name ?? pid,
        status: primaryStatus,
        ...(score ? { cvss3BaseScore: score.score, cvss3Severity: score.severity } : {}),
      });
    }
  }

  return {
    diagnostics,
    summary: {
      trackingId,
      category: category ?? 'unknown',
      title: title ?? '',
      productCount: products.size,
      vulnerabilityCount: vulnList.length,
      findings,
    },
  };
}
