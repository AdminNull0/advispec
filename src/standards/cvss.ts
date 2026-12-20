/**
 * Strict CVSS 3.1 Base Score calculator (FIRST.org Appendix A integer Roundup)
 * and CVSS 4.0 strict vector grammar validator.
 *
 * Why integer Roundup? Standard floating-point Math.ceil(x * 10) / 10 fails on
 * values like 4.0 + 0.0000000000000009 (IEEE-754 representation noise), bumping
 * a 4.0 score to 4.1. FIRST.org CVSS 3.1 Appendix A specifies exact scaling by
 * 100,000 before rounding up.
 */

export type CvssSeverity = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface Cvss31Result {
  readonly version: '3.1';
  readonly vector: string;
  readonly baseScore: number;
  readonly impactSubScore: number;
  readonly exploitabilitySubScore: number;
  readonly severity: CvssSeverity;
  readonly metrics: Readonly<Record<string, string>>;
}

export interface Cvss40Result {
  readonly version: '4.0';
  readonly vector: string;
  readonly metrics: Readonly<Record<string, string>>;
}

export type CvssParseResult =
  | { readonly ok: true; readonly value: Cvss31Result | Cvss40Result }
  | { readonly ok: false; readonly code: string; readonly message: string };

/** FIRST.org CVSS 3.1 Appendix A Roundup using exact integer scaling. */
export function cvss31RoundUp(value: number): number {
  const intInput = Math.round(value * 100_000);
  if (intInput % 10_000 === 0) {
    return intInput / 100_000;
  }
  return (Math.floor(intInput / 10_000) + 1) / 10;
}

export function severityFromScore(score: number): CvssSeverity {
  if (score === 0) return 'NONE';
  if (score < 4.0) return 'LOW';
  if (score < 7.0) return 'MEDIUM';
  if (score < 9.0) return 'HIGH';
  return 'CRITICAL';
}

const CVSS31_BASE_METRICS: Readonly<Record<string, ReadonlySet<string>>> = {
  AV: new Set(['N', 'A', 'L', 'P']),
  AC: new Set(['L', 'H']),
  PR: new Set(['N', 'L', 'H']),
  UI: new Set(['N', 'R']),
  S: new Set(['U', 'C']),
  C: new Set(['N', 'L', 'H']),
  I: new Set(['N', 'L', 'H']),
  A: new Set(['N', 'L', 'H']),
};

const CVSS31_OPTIONAL_METRICS: Readonly<Record<string, ReadonlySet<string>>> = {
  E: new Set(['X', 'U', 'P', 'F', 'H']),
  RL: new Set(['X', 'O', 'T', 'W', 'U']),
  RC: new Set(['X', 'U', 'R', 'C']),
  CR: new Set(['X', 'L', 'M', 'H']),
  IR: new Set(['X', 'L', 'M', 'H']),
  AR: new Set(['X', 'L', 'M', 'H']),
  MAV: new Set(['X', 'N', 'A', 'L', 'P']),
  MAC: new Set(['X', 'L', 'H']),
  MPR: new Set(['X', 'N', 'L', 'H']),
  MUI: new Set(['X', 'N', 'R']),
  MS: new Set(['X', 'U', 'C']),
  MC: new Set(['X', 'N', 'L', 'H']),
  MI: new Set(['X', 'N', 'L', 'H']),
  MA: new Set(['X', 'N', 'L', 'H']),
};

const CVSS40_BASE_METRICS: Readonly<Record<string, ReadonlySet<string>>> = {
  AV: new Set(['N', 'A', 'L', 'P']),
  AC: new Set(['L', 'H']),
  AT: new Set(['N', 'P']),
  PR: new Set(['N', 'L', 'H']),
  UI: new Set(['N', 'P', 'A']),
  VC: new Set(['H', 'L', 'N']),
  VI: new Set(['H', 'L', 'N']),
  VA: new Set(['H', 'L', 'N']),
  SC: new Set(['H', 'L', 'N']),
  SI: new Set(['H', 'L', 'N']),
  SA: new Set(['H', 'L', 'N']),
};

const CVSS40_OPTIONAL_METRICS: Readonly<Record<string, ReadonlySet<string>>> = {
  E: new Set(['X', 'A', 'P', 'U']),
  CR: new Set(['X', 'H', 'M', 'L']),
  IR: new Set(['X', 'H', 'M', 'L']),
  AR: new Set(['X', 'H', 'M', 'L']),
  MAV: new Set(['X', 'N', 'A', 'L', 'P']),
  MAC: new Set(['X', 'L', 'H']),
  MAT: new Set(['X', 'N', 'P']),
  MPR: new Set(['X', 'N', 'L', 'H']),
  MUI: new Set(['X', 'N', 'P', 'A']),
  MVC: new Set(['X', 'H', 'L', 'N']),
  MVI: new Set(['X', 'H', 'L', 'N']),
  MVA: new Set(['X', 'H', 'L', 'N']),
  MSC: new Set(['X', 'H', 'L', 'N']),
  MSI: new Set(['X', 'S', 'H', 'L', 'N']),
  MSA: new Set(['X', 'S', 'H', 'L', 'N']),
  S: new Set(['X', 'N', 'P']),
  AU: new Set(['X', 'N', 'Y']),
  R: new Set(['X', 'A', 'U', 'I']),
  V: new Set(['X', 'D', 'C']),
  RE: new Set(['X', 'L', 'M', 'H']),
  U: new Set(['X', 'Clear', 'Green', 'Amber', 'Red']),
};

const AV_W: Readonly<Record<string, number>> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_W: Readonly<Record<string, number>> = { L: 0.77, H: 0.44 };
const PR_U_W: Readonly<Record<string, number>> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C_W: Readonly<Record<string, number>> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_W: Readonly<Record<string, number>> = { N: 0.85, R: 0.62 };
const CIA_W: Readonly<Record<string, number>> = { N: 0, L: 0.22, H: 0.56 };

export function parseCvssVector(input: string): CvssParseResult {
  if (typeof input !== 'string' || input.length === 0) {
    return { ok: false, code: 'CVSS_EMPTY', message: 'CVSS vector must be a non-empty string.' };
  }
  if (input.trim() !== input || /\s/.test(input)) {
    return { ok: false, code: 'CVSS_WHITESPACE', message: `CVSS vector contains whitespace: "${input}".` };
  }

  const parts = input.split('/');
  if (parts.length < 2 || parts[0] !== 'CVSS:3.1' && parts[0] !== 'CVSS:4.0') {
    return {
      ok: false,
      code: 'CVSS_UNSUPPORTED_PREFIX',
      message: `CVSS vector must start with "CVSS:3.1/" or "CVSS:4.0/": "${input}".`,
    };
  }

  const is31 = parts[0] === 'CVSS:3.1';
  const baseTable = is31 ? CVSS31_BASE_METRICS : CVSS40_BASE_METRICS;
  const optTable = is31 ? CVSS31_OPTIONAL_METRICS : CVSS40_OPTIONAL_METRICS;

  const metrics: Record<string, string> = Object.create(null) as Record<string, string>;
  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i]!;
    const colon = seg.indexOf(':');
    if (colon <= 0 || colon === seg.length - 1 || seg.indexOf(':', colon + 1) >= 0) {
      return {
        ok: false,
        code: 'CVSS_BAD_METRIC_FORMAT',
        message: `Malformed metric segment "${seg}" in CVSS vector.`,
      };
    }
    const key = seg.slice(0, colon);
    const val = seg.slice(colon + 1);
    if (key in metrics) {
      return {
        ok: false,
        code: 'CVSS_DUPLICATE_METRIC',
        message: `Duplicate metric "${key}" in CVSS vector.`,
      };
    }
    const allowed = baseTable[key] ?? optTable[key];
    if (!allowed) {
      return {
        ok: false,
        code: 'CVSS_UNKNOWN_METRIC',
        message: `Unknown metric "${key}" for ${parts[0]}.`,
      };
    }
    if (!allowed.has(val)) {
      return {
        ok: false,
        code: 'CVSS_INVALID_METRIC_VALUE',
        message: `Invalid value "${val}" for metric "${key}" in ${parts[0]}.`,
      };
    }
    metrics[key] = val;
  }

  for (const requiredKey of Object.keys(baseTable)) {
    if (!(requiredKey in metrics)) {
      return {
        ok: false,
        code: 'CVSS_MISSING_BASE_METRIC',
        message: `Missing required base metric "${requiredKey}" for ${parts[0]}.`,
      };
    }
  }

  if (!is31) {
    return { ok: true, value: { version: '4.0', vector: input, metrics } };
  }

  const scopeChanged = metrics['S'] === 'C';
  const iss = 1 - (1 - CIA_W[metrics['C']!]!) * (1 - CIA_W[metrics['I']!]!) * (1 - CIA_W[metrics['A']!]!);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;

  const prWeight = scopeChanged ? PR_C_W[metrics['PR']!]! : PR_U_W[metrics['PR']!]!;
  const exploitability = 8.22 * AV_W[metrics['AV']!]! * AC_W[metrics['AC']!]! * prWeight * UI_W[metrics['UI']!]!;

  let baseScore: number;
  if (impact <= 0) {
    baseScore = 0;
  } else if (scopeChanged) {
    baseScore = cvss31RoundUp(Math.min(1.08 * (impact + exploitability), 10));
  } else {
    baseScore = cvss31RoundUp(Math.min(impact + exploitability, 10));
  }

  return {
    ok: true,
    value: {
      version: '3.1',
      vector: input,
      baseScore,
      impactSubScore: Number(impact.toFixed(4)),
      exploitabilitySubScore: Number(exploitability.toFixed(4)),
      severity: severityFromScore(baseScore),
      metrics,
    },
  };
}
