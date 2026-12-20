/**
 * Strict SemVer 2.0.0 parser and comparator (https://semver.org/spec/v2.0.0.html).
 * Uses BigInt for core and numeric prerelease identifiers so arbitrarily large
 * version numbers never silently lose precision in IEEE-754 doubles.
 */

export interface SemVer {
  readonly raw: string;
  readonly major: bigint;
  readonly minor: bigint;
  readonly patch: bigint;
  readonly prerelease: readonly string[];
  readonly build: readonly string[];
}

export type SemVerParseResult =
  | { readonly ok: true; readonly value: SemVer }
  | { readonly ok: false; readonly code: string; readonly message: string };

const NUMERIC_IDENT_RE = /^(0|[1-9]\d*)$/;
const ALPHA_IDENT_RE = /^[0-9A-Za-z-]+$/;
const SEMVER_OUTER_RE = /^([^+-]+)(?:-([^+]+))?(?:\+(.+))?$/;

export function parseSemVer(input: string): SemVerParseResult {
  if (typeof input !== 'string' || input.length === 0) {
    return { ok: false, code: 'SEMVER_EMPTY', message: 'Version string must be non-empty.' };
  }
  if (input.length > 256) {
    return { ok: false, code: 'SEMVER_TOO_LONG', message: 'Version string exceeds 256 characters.' };
  }
  if (input.trim() !== input) {
    return { ok: false, code: 'SEMVER_WHITESPACE', message: `Version "${input}" contains leading/trailing whitespace.` };
  }
  if (input.startsWith('v') || input.startsWith('V')) {
    return { ok: false, code: 'SEMVER_LEADING_V', message: `Strict SemVer 2.0.0 forbids a leading "v": "${input}".` };
  }

  const m = SEMVER_OUTER_RE.exec(input);
  if (!m) {
    return { ok: false, code: 'SEMVER_INVALID_FORMAT', message: `Invalid SemVer 2.0.0 string: "${input}".` };
  }

  const coreParts = m[1]!.split('.');
  if (coreParts.length !== 3) {
    return {
      ok: false,
      code: 'SEMVER_INVALID_CORE',
      message: `SemVer core must have exactly 3 dot-separated numeric parts (MAJOR.MINOR.PATCH): "${input}".`,
    };
  }

  for (const part of coreParts) {
    if (!NUMERIC_IDENT_RE.test(part)) {
      return {
        ok: false,
        code: 'SEMVER_INVALID_CORE_IDENTIFIER',
        message: `Core identifier "${part}" must be non-negative digits without leading zeros in "${input}".`,
      };
    }
  }

  // Handle "+build" appearing before "-prerelease" or double "++" / trailing "-".
  const prereleaseRaw = m[2];
  const buildRaw = m[3];
  const prerelease: string[] = [];
  if (prereleaseRaw !== undefined) {
    const parts = prereleaseRaw.split('.');
    for (const ident of parts) {
      if (ident.length === 0 || !ALPHA_IDENT_RE.test(ident)) {
        return {
          ok: false,
          code: 'SEMVER_INVALID_PRERELEASE',
          message: `Invalid prerelease identifier "${ident}" in "${input}".`,
        };
      }
      if (/^\d+$/.test(ident) && !NUMERIC_IDENT_RE.test(ident)) {
        return {
          ok: false,
          code: 'SEMVER_PRERELEASE_LEADING_ZERO',
          message: `Numeric prerelease identifier "${ident}" must not have leading zeros in "${input}".`,
        };
      }
      prerelease.push(ident);
    }
  }

  const build: string[] = [];
  if (buildRaw !== undefined) {
    const parts = buildRaw.split('.');
    for (const ident of parts) {
      if (ident.length === 0 || !ALPHA_IDENT_RE.test(ident)) {
        return {
          ok: false,
          code: 'SEMVER_INVALID_BUILD',
          message: `Invalid build metadata identifier "${ident}" in "${input}".`,
        };
      }
      build.push(ident);
    }
  }

  return {
    ok: true,
    value: {
      raw: input,
      major: BigInt(coreParts[0]!),
      minor: BigInt(coreParts[1]!),
      patch: BigInt(coreParts[2]!),
      prerelease,
      build,
    },
  };
}

/**
 * Precedence comparison per SemVer 2.0.0 §11.
 * Returns -1 if a < b, 0 if equal precedence (build metadata ignored), 1 if a > b.
 */
export function compareSemVer(a: SemVer, b: SemVer): -1 | 0 | 1 {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;

  const aPre = a.prerelease;
  const bPre = b.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  // A release version has higher precedence than a prerelease version.
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const len = Math.min(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    const x = aPre[i]!;
    const y = bPre[i]!;
    if (x === y) continue;
    const xNum = /^\d+$/.test(x);
    const yNum = /^\d+$/.test(y);
    if (xNum && yNum) {
      const xb = BigInt(x);
      const yb = BigInt(y);
      return xb < yb ? -1 : 1;
    }
    // Numeric identifiers always have lower precedence than non-numeric.
    if (xNum && !yNum) return -1;
    if (!xNum && yNum) return 1;
    return x < y ? -1 : 1;
  }

  if (aPre.length !== bPre.length) return aPre.length < bPre.length ? -1 : 1;
  return 0;
}
