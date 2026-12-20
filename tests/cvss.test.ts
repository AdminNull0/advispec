import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { cvss31RoundUp, parseCvssVector } from '../src/standards/cvss.js';

describe('cvss: FIRST.org CVSS 3.1 exact scoring & CVSS 4.0 validation', () => {
  const vectors: Array<[string, number, string]> = [
    // Classic Critical (Log4Shell-like)
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, 'CRITICAL'],
    // Classic High
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.5, 'HIGH'],
    // Scope unchanged Medium
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N', 5.4, 'MEDIUM'],
    // Scope changed Medium (XSS-like)
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1, 'MEDIUM'],
    // High with local access & high privileges
    ['CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H', 6.3, 'MEDIUM'],
    // Zero impact -> 0.0 NONE
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0, 'NONE'],
    // Physical access Low
    ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.6, 'LOW'],
    // Scope changed Critical boundary
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 9.9, 'CRITICAL'],
    // With optional temporal/environmental metrics allowed
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C', 9.8, 'CRITICAL'],
  ];

  for (const [vec, expectedScore, expectedSev] of vectors) {
    it(`scores ${vec} => ${expectedScore} (${expectedSev})`, () => {
      const res = parseCvssVector(vec);
      assert.equal(res.ok, true);
      if (res.ok && res.value.version === '3.1') {
        assert.equal(res.value.baseScore, expectedScore);
        assert.equal(res.value.severity, expectedSev);
      }
    });
  }

  it('prevents IEEE-754 float noise in Roundup (4.0000000000000009 -> 4.0)', () => {
    assert.equal(cvss31RoundUp(4.0000000000000009), 4.0);
    assert.equal(cvss31RoundUp(4.00001), 4.1);
    assert.equal(cvss31RoundUp(0), 0);
  });

  it('validates strict CVSS 4.0 vectors', () => {
    const ok = parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
    assert.equal(ok.ok, true);
    if (ok.ok) assert.equal(ok.value.version, '4.0');

    const bad = parseCvssVector('CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'); // missing AT
    assert.equal(bad.ok, false);
    if (!bad.ok) assert.equal(bad.code, 'CVSS_MISSING_BASE_METRIC');
  });

  it('rejects duplicate, unknown, invalid-value, and malformed vectors', () => {
    assert.equal(parseCvssVector('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N').ok, false);
    assert.equal(parseCvssVector('CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').ok, false);
    assert.equal(parseCvssVector('CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').ok, false);
    assert.equal(parseCvssVector('CVSS:3.1/AV:N/FOO:B/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').ok, false);
    assert.equal(parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H').ok, false); // missing A
    assert.equal(parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H ').ok, false);
  });
});
