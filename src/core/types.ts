/**
 * Shared diagnostic and result contracts for AdviSpec.
 * All parsers and validators emit deterministic, structured Diagnostics
 * with JSON Pointers and exact source locations so callers never guess why
 * an input was rejected.
 */

export type Severity = 'error' | 'warning' | 'info';

export type StandardId =
  | 'safe-json'
  | 'datetime'
  | 'semver'
  | 'purl'
  | 'cvss'
  | 'csaf-2.0'
  | 'openeox-1.0'
  | 'openvex-0.2.0'
  | 'reconcile';

export type AutoStandard = 'csaf-2.0' | 'openeox-1.0' | 'openvex-0.2.0';

export interface Diagnostic {
  /** Stable machine-readable rule identifier, e.g. JSON_DUPLICATE_KEY or CSAF_DANGLING_PRODUCT_REF. */
  readonly code: string;
  readonly severity: Severity;
  readonly standard: StandardId;
  /** RFC 6901 JSON Pointer to the offending node, or "" for document root. */
  readonly pointer: string;
  /** 1-based line number when source location is known. */
  readonly line?: number;
  /** 1-based UTF-16 column number when source location is known. */
  readonly column?: number;
  readonly message: string;
}

export interface ValidationStats {
  readonly bytes: number;
  readonly maxDepthObserved: number;
  readonly nodeCount: number;
  readonly errorCount: number;
  readonly warningCount: number;
  readonly infoCount: number;
  readonly durationMs: number;
}

export interface ValidationResult<TData = unknown> {
  readonly ok: boolean;
  readonly standard: AutoStandard | 'unknown';
  readonly diagnostics: readonly Diagnostic[];
  readonly stats: ValidationStats;
  readonly summary?: TData;
}

export interface ParseOptions {
  /** Maximum UTF-8 byte length accepted before aborting. Default: 2 MiB. */
  readonly maxBytes?: number;
  /** Maximum container nesting depth (arrays + objects). Default: 64. */
  readonly maxDepth?: number;
  /** Maximum total JSON values visited. Default: 100_000. */
  readonly maxNodes?: number;
  /** Reject BiDi Trojan-Source control characters (CVE-2021-42574). Default: true. */
  readonly rejectBidi?: boolean;
  /** Reject keys such as __proto__, constructor, prototype. Default: true. */
  readonly rejectPrototypePollutionKeys?: boolean;
}

export interface ValidateOptions extends ParseOptions {
  /** Force a specific standard instead of auto-detecting. */
  readonly standard?: AutoStandard;
  /** Reference RFC 3339 timestamp for deterministic OpenEoX lifecycle evaluation. */
  readonly asOf?: string;
}

export type LifecycleState =
  | 'pre-release'
  | 'general-availability'
  | 'end-of-sales'
  | 'end-of-security-support'
  | 'end-of-life'
  | 'unknown';

export interface ProductLifecycleEvaluation {
  readonly productId: string;
  readonly name: string;
  readonly state: LifecycleState;
  readonly asOf: string;
  readonly gaDate?: string;
  readonly eosDate?: string;
  readonly eossDate?: string;
  readonly eolDate?: string;
  /** Whole days until end-of-life (negative when already past EoL). */
  readonly daysUntilEol?: number;
  /** Whole days until end-of-security-support (negative when past EoSS). */
  readonly daysUntilEoss?: number;
}

export type VulnerabilityStatus =
  | 'affected'
  | 'not_affected'
  | 'fixed'
  | 'under_investigation'
  | 'unknown';

export interface NormalizedFinding {
  readonly sourceStandard: AutoStandard;
  readonly sourceId: string;
  readonly vulnerabilityId: string;
  readonly productKey: string;
  readonly productDisplay: string;
  readonly status: VulnerabilityStatus;
  readonly cvss3BaseScore?: number;
  readonly cvss3Severity?: string;
  readonly justification?: string;
  readonly actionStatement?: string;
}

export interface ReconciliationConflict {
  readonly code: string;
  readonly severity: Severity;
  readonly vulnerabilityId: string;
  readonly productKey: string;
  readonly message: string;
  readonly sources: readonly string[];
}

export interface ReconciliationReport {
  readonly ok: boolean;
  readonly asOf: string;
  readonly documentsValidated: number;
  readonly findingsCount: number;
  readonly conflictCount: number;
  readonly eolExposureCount: number;
  readonly findings: readonly NormalizedFinding[];
  readonly lifecycleByProduct: readonly ProductLifecycleEvaluation[];
  readonly conflicts: readonly ReconciliationConflict[];
  readonly diagnostics: readonly Diagnostic[];
}

/** Escape a single segment for an RFC 6901 JSON Pointer. */
export function escapePointerSegment(segment: string | number): string {
  return String(segment).replaceAll('~', '~0').replaceAll('/', '~1');
}

/** Append one segment to an RFC 6901 JSON Pointer. */
export function joinPointer(base: string, segment: string | number): string {
  return `${base}/${escapePointerSegment(segment)}`;
}

/** Measure exact UTF-8 byte length without Node-only Buffer (Workers-safe). */
const utf8Encoder = new TextEncoder();
export function utf8ByteLength(input: string): number {
  return utf8Encoder.encode(input).byteLength;
}
