import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const CLI = path.resolve(process.cwd(), 'dist', 'src', 'cli.js');

function runCli(args: string[], input?: string): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      encoding: 'utf8',
      input,
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err: any) {
    return {
      status: err.status ?? 1,
      stdout: String(err.stdout ?? ''),
      stderr: String(err.stderr ?? ''),
    };
  }
}

describe('cli: end-to-end subprocess verification', () => {
  it('scores valid CVSS 3.1 vector with exit code 0', () => {
    const r = runCli(['cvss', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '--format', 'json']);
    assert.equal(r.status, 0);
    const body = JSON.parse(r.stdout);
    assert.equal(body.value.baseScore, 10.0);
  });

  it('rejects invalid PURL with exit code 1', () => {
    const r = runCli(['purl', 'pkg:npm/lodash@1.0.0#../secret']);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /PURL_SUBPATH_TRAVERSAL/);
  });

  it('compares SemVer 2.0.0 via CLI', () => {
    const r = runCli(['semver', '1.0.0-alpha.1', '1.0.0-alpha.beta']);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /</);
  });

  it('validates hostile duplicate-key JSON from stdin with exit code 1', () => {
    const r = runCli(['validate', '-', '--format', 'json'], '{"a":1,"a":2}');
    assert.equal(r.status, 1);
    const body = JSON.parse(r.stdout);
    assert.equal(body.diagnostics[0].code, 'JSON_DUPLICATE_KEY');
  });

  it('returns exit code 2 on missing file', () => {
    const r = runCli(['validate', 'definitely-does-not-exist-xyz.json']);
    assert.equal(r.status, 2);
  });

  it('reconciles CSAF + OpenVEX + OpenEoX files from disk', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'advispec-cli-'));
    try {
      const eox = path.join(dir, 'eox.json');
      const vex = path.join(dir, 'vex.json');
      fs.writeFileSync(
        eox,
        JSON.stringify({
          spec_version: '1.0',
          records: [
            {
              product_id: 'p1',
              name: 'DemoPkg',
              purl: 'pkg:npm/demopkg@1.0.0',
              dates: { end_of_life: '2026-01-01T00:00:00Z' },
            },
          ],
        }),
      );
      fs.writeFileSync(
        vex,
        JSON.stringify({
          '@context': 'https://openvex.dev/ns/v0.2.0',
          '@id': 'v1',
          author: 'Test',
          timestamp: '2026-12-01T00:00:00Z',
          statements: [
            {
              vulnerability: { name: 'CVE-2026-0001' },
              products: ['pkg:npm/demopkg@1.0.0'],
              status: 'affected',
              action_statement: 'Upgrade immediately',
            },
          ],
        }),
      );

      const r = runCli(['reconcile', eox, vex, '--as-of', '2026-12-20T00:00:00Z', '--format', 'json']);
      assert.equal(r.status, 1);
      const report = JSON.parse(r.stdout);
      assert.equal(report.eolExposureCount, 1);
      assert.equal(report.conflicts[0].code, 'RECONCILE_EOL_ACTIVE_EXPOSURE');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
