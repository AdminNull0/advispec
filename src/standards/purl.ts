/**
 * Strict Package URL (purl) parser and canonical normalizer
 * (https://github.com/package-url/purl-spec).
 *
 * Canonical form:
 *   pkg:type/namespace/name@version?qualifiers#subpath
 */

export interface PackageUrl {
  readonly raw: string;
  readonly canonical: string;
  readonly type: string;
  readonly namespace?: string;
  readonly name: string;
  readonly version?: string;
  readonly qualifiers: Readonly<Record<string, string>>;
  readonly subpath?: string;
}

export type PurlParseResult =
  | { readonly ok: true; readonly value: PackageUrl }
  | { readonly ok: false; readonly code: string; readonly message: string };

const TYPE_RE = /^[a-z][a-z0-9.+-]*$/;
const QUAL_KEY_RE = /^[a-z][a-z0-9._-]*$/;

function safeDecode(input: string): string | null {
  try {
    return decodeURIComponent(input);
  } catch {
    return null;
  }
}

export function parsePurl(input: string): PurlParseResult {
  if (typeof input !== 'string' || input.length === 0) {
    return { ok: false, code: 'PURL_EMPTY', message: 'Package URL must be a non-empty string.' };
  }
  if (input.length > 2048) {
    return { ok: false, code: 'PURL_TOO_LONG', message: 'Package URL exceeds 2048 characters.' };
  }
  if (/\s/.test(input)) {
    return { ok: false, code: 'PURL_WHITESPACE', message: `Package URL contains whitespace: "${input}".` };
  }
  if (!input.startsWith('pkg:')) {
    return { ok: false, code: 'PURL_BAD_SCHEME', message: `Package URL must start with "pkg:": "${input}".` };
  }

  let rest = input.slice(4);
  // Strip any leading slashes permitted loosely by spec URI form (pkg://npm/...).
  rest = rest.replace(/^\/+/, '');

  // Split #subpath from right to left.
  let subpath: string | undefined;
  const hashIdx = rest.indexOf('#');
  if (hashIdx >= 0) {
    const rawSub = rest.slice(hashIdx + 1);
    rest = rest.slice(0, hashIdx);
    const decodedParts: string[] = [];
    for (const seg of rawSub.split('/')) {
      if (seg === '' || seg === '.') continue;
      if (seg === '..') {
        return {
          ok: false,
          code: 'PURL_SUBPATH_TRAVERSAL',
          message: `Package URL subpath must not contain ".." traversal segments: "${input}".`,
        };
      }
      const dec = safeDecode(seg);
      if (dec === null) {
        return { ok: false, code: 'PURL_BAD_ENCODING', message: `Invalid percent-encoding in subpath: "${seg}".` };
      }
      decodedParts.push(dec);
    }
    if (decodedParts.length > 0) subpath = decodedParts.join('/');
  }

  // Split ?qualifiers.
  const qualifiersObj: Record<string, string> = Object.create(null) as Record<string, string>;
  const qIdx = rest.indexOf('?');
  if (qIdx >= 0) {
    const rawQuals = rest.slice(qIdx + 1);
    rest = rest.slice(0, qIdx);
    if (rawQuals.length > 0) {
      for (const pair of rawQuals.split('&')) {
        if (!pair) continue;
        const eq = pair.indexOf('=');
        if (eq <= 0) {
          return {
            ok: false,
            code: 'PURL_BAD_QUALIFIER',
            message: `Qualifier "${pair}" must be formatted as key=value.`,
          };
        }
        const key = pair.slice(0, eq).toLowerCase();
        const rawVal = pair.slice(eq + 1);
        if (!QUAL_KEY_RE.test(key)) {
          return {
            ok: false,
            code: 'PURL_BAD_QUALIFIER_KEY',
            message: `Invalid qualifier key "${key}".`,
          };
        }
        if (key in qualifiersObj) {
          return {
            ok: false,
            code: 'PURL_DUPLICATE_QUALIFIER',
            message: `Duplicate qualifier key "${key}" in "${input}".`,
          };
        }
        const val = safeDecode(rawVal);
        if (val === null) {
          return { ok: false, code: 'PURL_BAD_ENCODING', message: `Invalid percent-encoding in qualifier "${key}".` };
        }
        if (val.length === 0) {
          return { ok: false, code: 'PURL_EMPTY_QUALIFIER', message: `Qualifier "${key}" must have a non-empty value.` };
        }
        qualifiersObj[key] = val;
      }
    }
  }

  // Split @version using lastIndexOf so scoped npm names (@scope/pkg@1.0.0) work cleanly.
  // Be careful: only treat @ as version separator if it follows a slash or is after name.
  let version: string | undefined;
  const lastSlash = rest.lastIndexOf('/');
  const atIdx = rest.indexOf('@', lastSlash >= 0 ? lastSlash + 1 : 0);
  if (atIdx >= 0) {
    const rawVer = rest.slice(atIdx + 1);
    rest = rest.slice(0, atIdx);
    const decVer = safeDecode(rawVer);
    if (decVer === null) {
      return { ok: false, code: 'PURL_BAD_ENCODING', message: `Invalid percent-encoding in version: "${rawVer}".` };
    }
    if (decVer.length === 0) {
      return { ok: false, code: 'PURL_EMPTY_VERSION', message: 'Empty version after "@" is invalid.' };
    }
    version = decVer;
  }

  const firstSlash = rest.indexOf('/');
  if (firstSlash <= 0) {
    return {
      ok: false,
      code: 'PURL_MISSING_NAME',
      message: `Package URL must include both type and name separated by "/": "${input}".`,
    };
  }

  const type = rest.slice(0, firstSlash).toLowerCase();
  if (!TYPE_RE.test(type)) {
    return { ok: false, code: 'PURL_BAD_TYPE', message: `Invalid package type "${type}".` };
  }

  const pathPart = rest.slice(firstSlash + 1).replace(/^\/+|\/+$/g, '');
  if (!pathPart) {
    return { ok: false, code: 'PURL_MISSING_NAME', message: `Package URL is missing package name: "${input}".` };
  }

  const segments = pathPart.split('/').filter((s) => s.length > 0);
  if (segments.length === 0) {
    return { ok: false, code: 'PURL_MISSING_NAME', message: `Package URL is missing package name: "${input}".` };
  }

  const decodedSegments: string[] = [];
  for (const s of segments) {
    const dec = safeDecode(s);
    if (dec === null) {
      return { ok: false, code: 'PURL_BAD_ENCODING', message: `Invalid percent-encoding in path segment "${s}".` };
    }
    decodedSegments.push(dec);
  }

  let rawName = decodedSegments.pop()!;
  let namespace = decodedSegments.length > 0 ? decodedSegments.join('/') : undefined;

  // Type-specific canonicalization rules from purl-spec.
  if (type === 'pypi') {
    rawName = rawName.toLowerCase().replaceAll('_', '-');
    if (namespace) namespace = namespace.toLowerCase();
  } else if (type === 'npm' || type === 'github' || type === 'bitbucket') {
    rawName = rawName.toLowerCase();
    if (namespace) namespace = namespace.toLowerCase();
  }

  // Canonical string with sorted qualifiers.
  const encSeg = (s: string) => encodeURIComponent(s).replaceAll('%40', '@');
  let canonical = `pkg:${type}/`;
  if (namespace) {
    canonical += namespace.split('/').map(encSeg).join('/') + '/';
  }
  canonical += encSeg(rawName);
  if (version !== undefined) canonical += `@${encodeURIComponent(version)}`;
  const sortedKeys = Object.keys(qualifiersObj).sort();
  if (sortedKeys.length > 0) {
    canonical +=
      '?' +
      sortedKeys
        .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(qualifiersObj[k]!)}`)
        .join('&');
  }
  if (subpath !== undefined) {
    canonical += '#' + subpath.split('/').map(encSeg).join('/');
  }

  const result: PackageUrl = {
    raw: input,
    canonical,
    type,
    ...(namespace !== undefined ? { namespace } : {}),
    name: rawName,
    ...(version !== undefined ? { version } : {}),
    qualifiers: qualifiersObj,
    ...(subpath !== undefined ? { subpath } : {}),
  };

  return { ok: true, value: result };
}
