#!/usr/bin/env node
/**
 * AdviSpec CLI — zero-dependency command-line interface.
 *
 * Commands:
 *   validate <file|-> [--standard csaf-2.0|openeox-1.0|openvex-0.2.0] [--as-of ISO] [--format text|json]
 *   reconcile <file1> <file2> [...] [--as-of ISO] [--format text|json]
 *   cvss <vector> [--format text|json]
 *   purl <purl> [--format text|json]
 *   semver <version> [compare-version] [--format text|json]
 *
 * Exit codes:
 *   0 = valid / no error diagnostics
 *   1 = validation error or conflict found
 *   2 = CLI usage / file read error
 */

import fs from 'node:fs';
import {
  compareSemVer,
  parseCvssVector,
  parsePurl,
  parseSemVer,
  reconcileDocuments,
  validateDocument,
  type AutoStandard,
  type Diagnostic,
} from './core/engine.js';

function printUsage(): void {
  console.error(
    [
      'AdviSpec 1.0.0 — Deterministic Security Advisory & Lifecycle Precision Engine',
      '',
      'Usage:',
      '  advispec validate <file|-> [--standard csaf-2.0|openeox-1.0|openvex-0.2.0] [--as-of ISO] [--max-bytes N] [--max-depth N] [--format text|json]',
      '  advispec reconcile <file1> <file2> [...] [--as-of ISO] [--format text|json]',
      '  advispec cvss <vector> [--format text|json]',
      '  advispec purl <purl> [--format text|json]',
      '  advispec semver <version> [other-version] [--format text|json]',
    ].join('\n'),
  );
}

function formatDiagnosticsText(diagnostics: readonly Diagnostic[]): string {
  if (diagnostics.length === 0) return '  (no diagnostics)';
  return diagnostics
    .map((d) => {
      const loc = d.line !== undefined ? `:${d.line}:${d.column ?? 1}` : '';
      const ptr = d.pointer || '/';
      return `  [${d.severity.toUpperCase()}] ${d.code} (${d.standard}) ${ptr}${loc}\n    ${d.message}`;
    })
    .join('\n');
}

function readInput(target: string): string {
  if (target === '-') {
    return fs.readFileSync(0, 'utf8');
  }
  return fs.readFileSync(target, 'utf8');
}

function parseFlags(args: string[]): {
  positional: string[];
  format: 'text' | 'json';
  standard?: AutoStandard;
  asOf?: string;
  maxBytes?: number;
  maxDepth?: number;
} {
  const positional: string[] = [];
  let format: 'text' | 'json' = 'text';
  let standard: AutoStandard | undefined;
  let asOf: string | undefined;
  let maxBytes: number | undefined;
  let maxDepth: number | undefined;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--format') {
      const v = args[++i];
      if (v !== 'text' && v !== 'json') throw new Error(`Invalid --format "${v}". Expected text|json.`);
      format = v;
    } else if (a === '--standard') {
      const v = args[++i];
      if (v !== 'csaf-2.0' && v !== 'openeox-1.0' && v !== 'openvex-0.2.0') {
        throw new Error(`Invalid --standard "${v}". Expected csaf-2.0|openeox-1.0|openvex-0.2.0.`);
      }
      standard = v;
    } else if (a === '--as-of') {
      asOf = args[++i];
      if (!asOf) throw new Error('--as-of requires an RFC 3339 timestamp.');
    } else if (a === '--max-bytes') {
      maxBytes = Number(args[++i]);
      if (!Number.isInteger(maxBytes) || maxBytes <= 0) throw new Error('--max-bytes must be a positive integer.');
    } else if (a === '--max-depth') {
      maxDepth = Number(args[++i]);
      if (!Number.isInteger(maxDepth) || maxDepth <= 0) throw new Error('--max-depth must be a positive integer.');
    } else if (a === '-h' || a === '--help') {
      printUsage();
      process.exit(0);
    } else if (a.startsWith('-') && a !== '-') {
      throw new Error(`Unknown flag "${a}".`);
    } else {
      positional.push(a);
    }
  }

  return {
    positional,
    format,
    ...(standard !== undefined ? { standard } : {}),
    ...(asOf !== undefined ? { asOf } : {}),
    ...(maxBytes !== undefined ? { maxBytes } : {}),
    ...(maxDepth !== undefined ? { maxDepth } : {}),
  };
}

function main(): number {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    printUsage();
    return 2;
  }

  const cmd = argv[0]!;
  if (cmd === '-h' || cmd === '--help') {
    printUsage();
    return 0;
  }
  let parsedArgs;
  try {
    parsedArgs = parseFlags(argv.slice(1));
  } catch (err) {
    console.error(`Usage error: ${(err as Error).message}`);
    return 2;
  }

  const { positional, format } = parsedArgs;

  if (cmd === 'validate') {
    if (positional.length !== 1) {
      console.error('Usage: advispec validate <file|-> [options]');
      return 2;
    }
    let raw: string;
    try {
      raw = readInput(positional[0]!);
    } catch (err) {
      console.error(`Failed to read "${positional[0]}": ${(err as Error).message}`);
      return 2;
    }
    const res = validateDocument(raw, {
      ...(parsedArgs.standard !== undefined ? { standard: parsedArgs.standard } : {}),
      ...(parsedArgs.asOf !== undefined ? { asOf: parsedArgs.asOf } : {}),
      ...(parsedArgs.maxBytes !== undefined ? { maxBytes: parsedArgs.maxBytes } : {}),
      ...(parsedArgs.maxDepth !== undefined ? { maxDepth: parsedArgs.maxDepth } : {}),
    });
    if (format === 'json') {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        `${res.ok ? 'PASS' : 'FAIL'} · standard=${res.standard} · errors=${res.stats.errorCount} warnings=${res.stats.warningCount} · ${res.stats.bytes}B depth=${res.stats.maxDepthObserved} (${res.stats.durationMs}ms)`,
      );
      console.log(formatDiagnosticsText(res.diagnostics));
    }
    return res.ok ? 0 : 1;
  }

  if (cmd === 'reconcile') {
    if (positional.length < 1) {
      console.error('Usage: advispec reconcile <file1> [file2 ...] [--as-of ISO] [--format text|json]');
      return 2;
    }
    const docs: string[] = [];
    for (const file of positional) {
      try {
        docs.push(readInput(file));
      } catch (err) {
        console.error(`Failed to read "${file}": ${(err as Error).message}`);
        return 2;
      }
    }
    const report = reconcileDocuments(docs, {
      ...(parsedArgs.asOf !== undefined ? { asOf: parsedArgs.asOf } : {}),
    });
    if (format === 'json') {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `${report.ok ? 'PASS' : 'FAIL'} · docs=${report.documentsValidated} findings=${report.findingsCount} conflicts=${report.conflictCount} eolExposures=${report.eolExposureCount} asOf=${report.asOf}`,
      );
      if (report.conflicts.length > 0) {
        console.log('Conflicts:');
        for (const c of report.conflicts) {
          console.log(`  [${c.severity.toUpperCase()}] ${c.code} ${c.vulnerabilityId} @ ${c.productKey}\n    ${c.message}`);
        }
      }
      if (report.diagnostics.length > 0) {
        console.log('Diagnostics:');
        console.log(formatDiagnosticsText(report.diagnostics));
      }
    }
    return report.ok ? 0 : 1;
  }

  if (cmd === 'cvss') {
    if (positional.length !== 1) {
      console.error('Usage: advispec cvss <vector>');
      return 2;
    }
    const res = parseCvssVector(positional[0]!);
    if (format === 'json') console.log(JSON.stringify(res, null, 2));
    else if (res.ok && res.value.version === '3.1') {
      console.log(`VALID CVSS 3.1 · score=${res.value.baseScore} (${res.value.severity}) · impact=${res.value.impactSubScore} exploitability=${res.value.exploitabilitySubScore}`);
    } else if (res.ok) {
      console.log(`VALID CVSS 4.0 vector · metrics=${Object.keys(res.value.metrics).length}`);
    } else {
      console.log(`INVALID [${res.code}] ${res.message}`);
    }
    return res.ok ? 0 : 1;
  }

  if (cmd === 'purl') {
    if (positional.length !== 1) {
      console.error('Usage: advispec purl <purl>');
      return 2;
    }
    const res = parsePurl(positional[0]!);
    if (format === 'json') console.log(JSON.stringify(res, null, 2));
    else if (res.ok) console.log(`VALID · canonical=${res.value.canonical}`);
    else console.log(`INVALID [${res.code}] ${res.message}`);
    return res.ok ? 0 : 1;
  }

  if (cmd === 'semver') {
    if (positional.length < 1 || positional.length > 2) {
      console.error('Usage: advispec semver <version> [other-version]');
      return 2;
    }
    const a = parseSemVer(positional[0]!);
    if (!a.ok) {
      if (format === 'json') console.log(JSON.stringify(a, null, 2));
      else console.log(`INVALID [${a.code}] ${a.message}`);
      return 1;
    }
    if (positional.length === 2) {
      const b = parseSemVer(positional[1]!);
      if (!b.ok) {
        if (format === 'json') console.log(JSON.stringify(b, null, 2));
        else console.log(`INVALID [${b.code}] ${b.message}`);
        return 1;
      }
      const cmp = compareSemVer(a.value, b.value);
      const sym = cmp < 0 ? '<' : cmp > 0 ? '>' : '==';
      if (format === 'json') console.log(JSON.stringify({ ok: true, a: a.value.raw, b: b.value.raw, compare: cmp }, null, 2));
      else console.log(`${a.value.raw} ${sym} ${b.value.raw}`);
      return 0;
    }
    if (format === 'json') console.log(JSON.stringify({ ok: true, raw: a.value.raw, major: a.value.major.toString(), minor: a.value.minor.toString(), patch: a.value.patch.toString(), prerelease: a.value.prerelease, build: a.value.build }, null, 2));
    else console.log(`VALID SemVer 2.0.0 · ${a.value.raw}`);
    return 0;
  }

  console.error(`Unknown command "${cmd}".`);
  printUsage();
  return 2;
}

process.exit(main());
