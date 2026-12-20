import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validateDocument } from '../src/core/engine.js';
import { reconcileDocuments } from '../src/core/reconcile.js';
import type { OpenEoxSummary } from '../src/standards/openeox.js';

const validCsaf = {
  document: {
    csaf_version: '2.0',
    category: 'csaf_vex',
    title: 'Sample CSAF VEX Advisory',
    publisher: {
      category: 'vendor',
      name: 'Example Corp',
      namespace: 'https://security.example.com',
    },
    tracking: {
      id: 'EXAMPLE-SA-2026-001',
      status: 'final',
      initial_release_date: '2026-12-01T10:00:00Z',
      current_release_date: '2026-12-05T12:00:00Z',
      revision_history: [
        { number: '1.0.0', date: '2026-12-01T10:00:00Z', summary: 'Initial release' },
        { number: '1.1.0', date: '2026-12-05T12:00:00Z', summary: 'Added VEX flags' },
      ],
    },
  },
  product_tree: {
    full_product_names: [
      {
        product_id: 'PROD-API-1',
        name: 'Example API 1.4.0',
        product_identification_helper: { purl: 'pkg:npm/example-api@1.4.0' },
      },
      {
        product_id: 'PROD-CLI-2',
        name: 'Example CLI 2.0.0',
        product_identification_helper: { purl: 'pkg:pypi/Example_CLI@2.0.0' },
      },
    ],
  },
  vulnerabilities: [
    {
      cve: 'CVE-2026-12345',
      title: 'Remote code execution in Example API',
      scores: [
        {
          products: ['PROD-API-1'],
          cvss_v3: {
            version: '3.1',
            vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
            baseScore: 10.0,
          },
        },
      ],
      flags: [
        { label: 'component_not_present', product_ids: ['PROD-CLI-2'] },
      ],
      product_status: {
        known_affected: ['PROD-API-1'],
        known_not_affected: ['PROD-CLI-2'],
      },
    },
  ],
};

const validOpenEox = {
  spec_version: '1.0',
  records: [
    {
      product_id: 'PROD-API-1',
      name: 'Example API 1.4.0',
      purl: 'pkg:npm/example-api@1.4.0',
      dates: {
        general_availability: '2023-01-01T00:00:00Z',
        end_of_sales: '2025-06-01T00:00:00Z',
        end_of_security_support: '2026-06-01T00:00:00Z',
        end_of_life: '2026-12-01T00:00:00Z',
      },
    },
  ],
};

const validOpenVex = {
  '@context': 'https://openvex.dev/ns/v0.2.0',
  '@id': 'https://example.com/vex/2026-001',
  author: 'Example SecOps',
  timestamp: '2026-12-10T00:00:00Z',
  statements: [
    {
      vulnerability: { name: 'CVE-2026-12345' },
      products: [{ '@id': 'pkg:npm/example-api@1.4.0' }],
      status: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
    },
  ],
};

describe('CSAF 2.0 semantic validation', () => {
  it('accepts a clean CSAF 2.0 VEX document', () => {
    const res = validateDocument(JSON.stringify(validCsaf, null, 2));
    assert.equal(res.ok, true);
    assert.equal(res.standard, 'csaf-2.0');
    assert.equal(res.stats.errorCount, 0);
  });

  it('catches duplicate product_id, dangling refs, and contradictory statuses', () => {
    const bad = structuredClone(validCsaf);
    bad.product_tree.full_product_names.push({
      product_id: 'PROD-API-1',
      name: 'Duplicate',
      product_identification_helper: { purl: 'pkg:npm/dup@1.0.0' },
    });
    bad.vulnerabilities[0]!.product_status.known_affected.push('PROD-MISSING');
    bad.vulnerabilities[0]!.product_status.known_not_affected.push('PROD-API-1');

    const res = validateDocument(JSON.stringify(bad));
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('CSAF_DUPLICATE_PRODUCT_ID'));
    assert.ok(codes.has('CSAF_DANGLING_PRODUCT_REF'));
    assert.ok(codes.has('CSAF_CONTRADICTORY_STATUS'));
  });

  it('catches CVSS score tampering mismatch', () => {
    const bad = structuredClone(validCsaf);
    bad.vulnerabilities[0]!.scores[0]!.cvss_v3.baseScore = 4.2; // tampered from 10.0
    const res = validateDocument(JSON.stringify(bad));
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'CSAF_CVSS_SCORE_MISMATCH'));
  });

  it('catches tracking date inversion and cyclic product_tree relationships', () => {
    const bad = structuredClone(validCsaf) as any;
    bad.document.tracking.current_release_date = '2026-11-01T00:00:00Z';
    bad.product_tree.relationships = [
      {
        category: 'default_component_of',
        product_reference: 'PROD-API-1',
        relates_to_product_reference: 'PROD-CLI-2',
        full_product_name: { product_id: 'REL-1', name: 'Rel 1' },
      },
      {
        category: 'default_component_of',
        product_reference: 'PROD-CLI-2',
        relates_to_product_reference: 'PROD-API-1',
        full_product_name: { product_id: 'REL-2', name: 'Rel 2' },
      },
    ];
    const res = validateDocument(JSON.stringify(bad));
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('CSAF_DATE_INVERSION'));
    assert.ok(codes.has('CSAF_RELATIONSHIP_CYCLE'));
  });
});

describe('OpenEoX 1.0 lifecycle validation & evaluation', () => {
  it('evaluates exact lifecycle states across timeline boundaries', () => {
    const raw = JSON.stringify(validOpenEox);
    const pre = validateDocument(raw, { asOf: '2022-12-31T23:59:59Z' });
    assert.equal(pre.ok, true);
    assert.equal((pre.summary as OpenEoxSummary).evaluations[0]?.state, 'pre-release');

    const ga = validateDocument(raw, { asOf: '2024-01-01T00:00:00Z' });
    assert.equal((ga.summary as OpenEoxSummary).evaluations[0]?.state, 'general-availability');

    const eoss = validateDocument(raw, { asOf: '2026-07-01T00:00:00Z' });
    assert.equal((eoss.summary as OpenEoxSummary).evaluations[0]?.state, 'end-of-security-support');

    const eol = validateDocument(raw, { asOf: '2026-12-20T00:00:00Z' });
    const ev = (eol.summary as OpenEoxSummary).evaluations[0];
    assert.equal(ev?.state, 'end-of-life');
    assert.equal(ev?.daysUntilEol, -19);
  });

  it('rejects chronological lifecycle inversions (EoL before EoSS)', () => {
    const bad = structuredClone(validOpenEox);
    bad.records[0]!.dates.end_of_life = '2026-01-01T00:00:00Z';
    const res = validateDocument(JSON.stringify(bad), { asOf: '2026-12-20T00:00:00Z' });
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'OPENEOX_DATE_ORDER_VIOLATION'));
  });
});

describe('OpenVEX 0.2.0 validation', () => {
  it('accepts valid OpenVEX and rejects not_affected missing justification', () => {
    assert.equal(validateDocument(JSON.stringify(validOpenVex)).ok, true);

    const bad = structuredClone(validOpenVex) as any;
    delete bad.statements[0].justification;
    const res = validateDocument(JSON.stringify(bad));
    assert.equal(res.ok, false);
    assert.ok(res.diagnostics.some((d) => d.code === 'OPENVEX_MISSING_JUSTIFICATION'));
  });
});

describe('reconcile: cross-standard conflict & EoL escalation', () => {
  it('flags CSAF vs OpenVEX contradiction and active EoL exposure', () => {
    const report = reconcileDocuments(
      [JSON.stringify(validCsaf), JSON.stringify(validOpenVex), JSON.stringify(validOpenEox)],
      { asOf: '2026-12-20T00:00:00Z' },
    );
    assert.equal(report.ok, false);
    const codes = new Set(report.conflicts.map((c) => c.code));
    assert.ok(codes.has('RECONCILE_STATUS_CONFLICT'));
    assert.ok(codes.has('RECONCILE_EOL_ACTIVE_EXPOSURE'));
    assert.equal(report.eolExposureCount, 1);
  });
});
