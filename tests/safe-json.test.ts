import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseSafeJson } from '../src/core/safe-json.js';

describe('safe-json: hostile input & RFC 8259 precision', () => {
  it('parses valid nested JSON and records exact line/column locations', () => {
    const raw = '{\n  "a": [\n    true,\n    42,\n    "hi"\n  ]\n}';
    const res = parseSafeJson(raw);
    assert.equal(res.ok, true);
    assert.equal(res.diagnostics.length, 0);
    assert.deepEqual(res.locations.get('/a/1'), { line: 4, column: 5 });
    assert.equal(res.maxDepthObserved, 2);
    assert.equal(res.nodeCount, 5);
  });

  it('rejects empty string', () => {
    const res = parseSafeJson('');
    assert.equal(res.ok, false);
    assert.equal(res.diagnostics[0]?.code, 'JSON_EMPTY');
  });

  it('rejects UTF-8 BOM', () => {
    const res = parseSafeJson('\uFEFF{"a":1}');
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'JSON_BOM_FORBIDDEN'));
  });

  it('detects duplicate object keys (parser-differential defense)', () => {
    const res = parseSafeJson('{"status":"not_affected","status":"affected"}');
    assert.equal(res.ok, false);
    const dup = res.diagnostics.find((d) => d.code === 'JSON_DUPLICATE_KEY');
    assert.ok(dup, 'expected JSON_DUPLICATE_KEY');
    assert.equal(dup.pointer, '/status');
    assert.equal(dup.line, 1);
  });

  it('detects duplicate escaped keys that normalize identically', () => {
    const res = parseSafeJson('{"a":1,"\\u0061":2}');
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'JSON_DUPLICATE_KEY'));
  });

  it('blocks __proto__, constructor, and prototype pollution keys', () => {
    for (const key of ['__proto__', 'constructor', 'prototype']) {
      const res = parseSafeJson(`{"${key}":{"polluted":true}}`);
      assert.equal(res.ok, false, `expected rejection for ${key}`);
      assert.ok(res.diagnostics.some((d) => d.code === 'JSON_PROTOTYPE_POLLUTION_KEY'));
    }
    // Verify global Object.prototype was never touched
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
  });

  it('rejects Unicode BiDi Trojan-Source characters (CVE-2021-42574)', () => {
    const res = parseSafeJson('{"note":"safe\u202Etxt"}');
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'JSON_BIDI_CONTROL'));
  });

  it('allows valid surrogate pairs (emoji) and rejects lone surrogates', () => {
    const ok = parseSafeJson('{"e":"\\uD83D\\uDEE1"}');
    assert.equal(ok.ok, true);

    const badHi = parseSafeJson('{"e":"\\uD800"}');
    assert.equal(badHi.ok, false);
    assert.ok(badHi.diagnostics.some((d) => d.code === 'JSON_LONE_SURROGATE'));

    const badLo = parseSafeJson('{"e":"\\uDC00"}');
    assert.equal(badLo.ok, false);
    assert.ok(badLo.diagnostics.some((d) => d.code === 'JSON_LONE_SURROGATE'));
  });

  it('enforces maxDepth limit without stack overflow', () => {
    const deep = '['.repeat(70) + ']'.repeat(70);
    const res = parseSafeJson(deep, { maxDepth: 64 });
    assert.equal(res.ok, false);
    assert.equal(res.diagnostics[0]?.code, 'JSON_DEPTH_LIMIT');
  });

  it('enforces maxBytes limit accurately for multi-byte UTF-8', () => {
    const res = parseSafeJson('{"x":"éééé"}', { maxBytes: 10 });
    assert.equal(res.ok, false);
    assert.equal(res.diagnostics[0]?.code, 'JSON_SIZE_LIMIT');
  });

  it('enforces maxNodes limit', () => {
    const res = parseSafeJson('[1,2,3,4,5,6]', { maxNodes: 4 });
    assert.equal(res.ok, false);
    assert.equal(res.diagnostics[0]?.code, 'JSON_NODE_LIMIT');
  });

  it('rejects trailing commas, leading zeros, unescaped control chars, and trailing garbage', () => {
    assert.equal(parseSafeJson('{"a":1,}').diagnostics[0]?.code, 'JSON_TRAILING_COMMA');
    assert.equal(parseSafeJson('[1,]').diagnostics[0]?.code, 'JSON_TRAILING_COMMA');
    assert.equal(parseSafeJson('01').diagnostics[0]?.code, 'JSON_LEADING_ZERO');
    assert.equal(parseSafeJson('{"a":"x\ny"}').diagnostics[0]?.code, 'JSON_UNESCAPED_CONTROL');
    assert.equal(parseSafeJson('{"a":1} extra').diagnostics[0]?.code, 'JSON_TRAILING_DATA');
  });

  it('rejects IEEE-754 overflowing numbers', () => {
    const res = parseSafeJson('1e400');
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'JSON_NUMBER_OVERFLOW'));
  });

  it('escapes RFC 6901 JSON Pointer characters ~ and /', () => {
    const res = parseSafeJson('{"a/b~c":{"a/b~c":1}}');
    assert.equal(res.ok, true);
    assert.ok(res.locations.has('/a~1b~0c/a~1b~0c'));
  });
});
