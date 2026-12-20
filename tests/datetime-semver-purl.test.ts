import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isLeapYear, parseRfc3339, wholeDaysBetween } from '../src/core/datetime.js';
import { compareSemVer, parseSemVer } from '../src/standards/semver.js';
import { parsePurl } from '../src/standards/purl.js';

describe('datetime: strict RFC 3339 calendar & timezone math', () => {
  it('applies exact Gregorian leap-year rules', () => {
    assert.equal(isLeapYear(2000), true);
    assert.equal(isLeapYear(2024), true);
    assert.equal(isLeapYear(1900), false);
    assert.equal(isLeapYear(2100), false);
    assert.equal(isLeapYear(2025), false);
  });

  it('accepts valid Feb 29 on leap years and rejects century/non-leap traps', () => {
    assert.equal(parseRfc3339('2024-02-29T12:00:00Z').ok, true);
    assert.equal(parseRfc3339('2000-02-29T00:00:00+00:00').ok, true);

    const y2025 = parseRfc3339('2025-02-29T12:00:00Z');
    assert.equal(y2025.ok, false);
    assert.equal(y2025.code, 'DATETIME_INVALID_DAY');

    const y1900 = parseRfc3339('1900-02-29T12:00:00Z');
    assert.equal(y1900.ok, false);
    assert.equal(y1900.code, 'DATETIME_INVALID_DAY');

    assert.equal(parseRfc3339('2024-04-31T00:00:00Z').ok, false);
  });

  it('handles timezone offsets and rejects out-of-range offsets', () => {
    const a = parseRfc3339('2026-06-01T12:00:00Z');
    const b = parseRfc3339('2026-06-01T06:00:00-06:00');
    assert.equal(a.ok && b.ok, true);
    if (a.ok && b.ok) {
      assert.equal(a.value.epochMs, b.value.epochMs);
    }

    assert.equal(parseRfc3339('2026-06-01T12:00:00+24:00').ok, false);
    assert.equal(parseRfc3339('2026-06-01T12:00:00-05:60').ok, false);
    assert.equal(parseRfc3339('2026-06-01T12:00:00').ok, false); // missing TZ
  });

  it('accepts RFC 3339 leap second only on Jun 30 / Dec 31 23:59:60Z', () => {
    assert.equal(parseRfc3339('2016-12-31T23:59:60Z').ok, true);
    assert.equal(parseRfc3339('2015-06-30T23:59:60Z').ok, true);
    assert.equal(parseRfc3339('2016-12-30T23:59:60Z').ok, false);
    assert.equal(parseRfc3339('2016-12-31T12:00:60Z').ok, false);
  });

  it('computes floored whole days across negative intervals', () => {
    assert.equal(wholeDaysBetween(0, 86_400_000), 1);
    assert.equal(wholeDaysBetween(86_400_000, 0), -1);
    assert.equal(wholeDaysBetween(1000, 0), -1);
  });
});

describe('semver: strict SemVer 2.0.0 parsing & precedence', () => {
  it('enforces official SemVer 2.0.0 §11 precedence chain', () => {
    const ordered = [
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0-rc.1',
      '1.0.0',
      '1.0.1',
      '2.0.0',
    ].map((v) => {
      const r = parseSemVer(v);
      assert.equal(r.ok, true, `should parse ${v}`);
      return r.value;
    });

    for (let i = 0; i < ordered.length - 1; i++) {
      assert.equal(compareSemVer(ordered[i]!, ordered[i + 1]!), -1, `${ordered[i]!.raw} < ${ordered[i + 1]!.raw}`);
      assert.equal(compareSemVer(ordered[i + 1]!, ordered[i]!), 1);
    }
  });

  it('ignores build metadata in precedence comparison', () => {
    const a = parseSemVer('1.0.0+20130313144700');
    const b = parseSemVer('1.0.0+exp.sha.5114f85');
    assert.equal(a.ok && b.ok, true);
    if (a.ok && b.ok) assert.equal(compareSemVer(a.value, b.value), 0);
  });

  it('rejects leading v, leading zeros, and malformed prereleases', () => {
    for (const bad of ['v1.0.0', '01.0.0', '1.02.0', '1.0.03', '1.0.0-01', '1.0', '1.0.0-', '1.0.0+']) {
      assert.equal(parseSemVer(bad).ok, false, `expected rejection for "${bad}"`);
    }
  });

  it('compares arbitrarily large BigInt core versions accurately', () => {
    const a = parseSemVer('9007199254740993.0.0');
    const b = parseSemVer('9007199254740992.0.0');
    assert.equal(a.ok && b.ok, true);
    if (a.ok && b.ok) assert.equal(compareSemVer(a.value, b.value), 1);
  });
});

describe('purl: strict Package URL parsing & canonicalization', () => {
  it('canonicalizes PyPI underscores/case and sorts qualifiers', () => {
    const res = parsePurl('pkg:PyPI/Django_Rest_Framework@3.14.0?b=2&a=1#src/index.py');
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.canonical, 'pkg:pypi/django-rest-framework@3.14.0?a=1&b=2#src/index.py');
    }
  });

  it('handles scoped npm packages cleanly', () => {
    const res = parsePurl('pkg:npm/%40angular/core@18.2.0');
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.namespace, '@angular');
      assert.equal(res.value.name, 'core');
      assert.equal(res.value.version, '18.2.0');
    }
  });

  it('rejects subpath traversal, bad scheme, whitespace, duplicate/empty qualifiers', () => {
    assert.equal(parsePurl('pkg:npm/lodash@4.17.21#../etc/passwd').ok, false);
    assert.equal(parsePurl('npm/lodash@4.17.21').ok, false);
    assert.equal(parsePurl('pkg:npm/lo dash@1.0.0').ok, false);
    assert.equal(parsePurl('pkg:npm/lodash@1.0?a=1&a=2').ok, false);
    assert.equal(parsePurl('pkg:npm/lodash@1.0?a=').ok, false);
    assert.equal(parsePurl('pkg:npm/lodash@1.0?badpair').ok, false);
    assert.equal(parsePurl('pkg:npm/lodash@%ZZ').ok, false);
  });
});
