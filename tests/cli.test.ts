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
  it('prints help with exit code 0 and rejects unknown flags/commands with exit code 2', () => {
    assert.equal(runCli(['--help']).status, 0);
    assert.equal(runCli([]).status, 2);
    assert.equal(runCli(['bogus-cmd']).status, 2);
    assert.equal(runCli(['validate', '--bogus']).status, 2);
    assert.equal(runCli(['validate', '-', '--format', 'xml']).status, 2);
  });

  it('scores valid CVSS 3.1/4.0 and rejects invalid vector', () => {
    const r = runCli(['cvss', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '--format', 'json']);
    assert.equal(r.status, 0);
    assert.equal(JSON.parse(r.stdout).value.baseScore, 10.0);

    const v4 = runCli(['cvss', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N']);
    assert.equal(v4.status, 0);
    assert.match(v4.stdout, /VALID CVSS 4\.0/);

    const bad = runCli(['cvss', 'CVSS:3.1/BAD']);
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /INVALID/);
  });

  it('parses valid PURL and rejects traversal PURL', () => {
    const ok = runCli(['purl', 'pkg:PyPI/Flask_Cors@4.0.0']);
    assert.equal(ok.status, 0);
    assert.match(ok.stdout, /pkg:pypi\/flask-cors@4\.0\.0/);

    const bad = runCli(['purl', 'pkg:npm/lodash@1.0.0#../secret']);
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /PURL_SUBPATH_TRAVERSAL/);
  });

  it('handles SemVer single, compare, and invalid cases', () => {
    assert.equal(runCli(['semver', '1.2.3']).status, 0);
    assert.equal(runCli(['semver', '1.2.3', '--format', 'json']).status, 0);

    const cmp = runCli(['semver', '1.0.0-alpha.1', '1.0.0-alpha.beta']);
    assert.equal(cmp.status, 0);
    assert.match(cmp.stdout, /</);

    assert.equal(runCli(['semver', 'v1.2.3']).status, 1);
  });

  it('validates hostile duplicate-key JSON and limits from stdin', () => {
    const dup = runCli(['validate', '-', '--format', 'json'], '{"a":1,"a":2}');
    assert.equal(dup.status, 1);
    assert.equal(JSON.parse(dup.stdout).diagnostics[0].code, 'JSON_DUPLICATE_KEY');

    const txt = runCli(['validate', '-', '--max-bytes', '5', '--max-depth', '2', '--standard', 'csaf-2.0'], '{"a":123}');
    assert.equal(txt.status, 1);
    assert.match(txt.stdout, /JSON_SIZE_LIMIT/);
  });

  it('returns exit code 2 on missing file', () => {
    const r = runCli(['validate', 'definitely-does-not-exist-xyz.json']);
    assert.equal(r.status, 2);
  });

  it('reconciles CSAF + OpenVEX + OpenEoX files from disk in json and text mode', () => {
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

      const rJson = runCli(['reconcile', eox, vex, '--as-of', '2026-12-20T00:00:00Z', '--format', 'json']);
      assert.equal(rJson.status, 1);
      const report = JSON.parse(rJson.stdout);
      assert.equal(report.eolExposureCount, 1);
      assert.equal(report.conflicts[0].code, 'RECONCILE_EOL_ACTIVE_EXPOSURE');

      const rTxt = runCli(['reconcile', eox, vex, '--as-of', '2026-12-20T00:00:00Z']);
      assert.equal(rTxt.status, 1);
      assert.match(rTxt.stdout, /RECONCILE_EOL_ACTIVE_EXPOSURE/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
