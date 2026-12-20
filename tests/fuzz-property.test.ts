import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validateDocument } from '../src/core/engine.js';
import { parseCvssVector } from '../src/standards/cvss.js';
import { parsePurl } from '../src/standards/purl.js';
import { parseSemVer } from '../src/standards/semver.js';
import { parseRfc3339 } from '../src/core/datetime.js';

/** Deterministic xorshift32 PRNG so every fuzz failure is 100% reproducible. */
function makeRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return (s >>> 0) / 0x100000000;
  };
}

const ALPHABET = '{}[]:,"\'\\/\n\r\t0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_.@?#&+=%$!~^`|\u202E\u0000\uFEFF';

function randomHostileString(rng: () => number, maxLen: number): string {
  const len = Math.floor(rng() * maxLen);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += ALPHABET[Math.floor(rng() * ALPHABET.length)];
  }
  return out;
}

describe('fuzz/property: deterministic hostile mutation resilience', () => {
  it('survives 1,200 seeded hostile inputs to validateDocument with zero throws and deterministic output', () => {
    const rng = makeRng(0xc0de2026);
    const seeds = [
      '{"document":{"csaf_version":"2.0","category":"csaf_vex","title":"T","publisher":{"category":"vendor","name":"N","namespace":"https://e.org"},"tracking":{"id":"1","status":"final","initial_release_date":"2026-01-01T00:00:00Z","current_release_date":"2026-01-02T00:00:00Z","revision_history":[{"number":"1","date":"2026-01-01T00:00:00Z","summary":"s"}]}}}',
      '{"@context":"https://openvex.dev/ns/v0.2.0","@id":"v1","author":"a","timestamp":"2026-01-01T00:00:00Z","statements":[]}',
      '{"spec_version":"1.0","records":[{"product_id":"p1","name":"P","dates":{"end_of_life":"2026-12-31T00:00:00Z"}}]}',
    ];

    for (let i = 0; i < 1200; i++) {
      let input: string;
      if (i % 3 === 0) {
        input = randomHostileString(rng, 180);
      } else {
        const base = seeds[i % seeds.length]!;
        const cut = Math.floor(rng() * base.length);
        const ins = randomHostileString(rng, 18);
        input = base.slice(0, cut) + ins + base.slice(cut + Math.floor(rng() * 6));
      }

      const a = validateDocument(input, { maxDepth: 32, maxBytes: 16384 });
      const b = validateDocument(input, { maxDepth: 32, maxBytes: 16384 });

      // Determinism property: identical input yields identical diagnostics (excluding timing).
      assert.equal(a.ok, b.ok, `determinism failed at seed idx ${i}`);
      assert.equal(a.standard, b.standard);
      assert.deepEqual(a.diagnostics, b.diagnostics, `diagnostics diverged at seed idx ${i}`);
    }
  });

  it('survives 400 seeded hostile inputs across cvss, purl, semver, and datetime parsers', () => {
    const rng = makeRng(0xbad1dea);
    for (let i = 0; i < 400; i++) {
      const s = randomHostileString(rng, 80);
      assert.equal(typeof parseCvssVector(s).ok, 'boolean');
      assert.equal(typeof parsePurl(s).ok, 'boolean');
      assert.equal(typeof parseSemVer(s).ok, 'boolean');
      assert.equal(typeof parseRfc3339(s).ok, 'boolean');
    }
  });

  it('enforces bounded latency on deeply nested and wide hostile payloads', () => {
    const nested = '{"a":'.repeat(200) + '1' + '}'.repeat(200);
    const t0 = performance.now();
    const r = validateDocument(nested, { maxDepth: 64 });
    const elapsed = performance.now() - t0;
    assert.equal(r.ok, false);
    assert.equal(r.diagnostics[0]?.code, 'JSON_DEPTH_LIMIT');
    assert.ok(elapsed < 50, `expected <50ms, took ${elapsed}ms`);
  });
});
