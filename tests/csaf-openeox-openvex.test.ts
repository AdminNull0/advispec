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
  it('accepts a clean CSAF 2.0 VEX document with nested branches and CVSS 4.0', () => {
    const doc = structuredClone(validCsaf) as any;
    doc.product_tree.branches = [
      {
        category: 'vendor',
        name: 'Example Corp',
        branches: [
          {
            category: 'product_name',
            name: 'Example Gateway',
            product: {
              product_id: 'PROD-GW-1',
              name: 'Example Gateway 3.0',
              product_identification_helper: { purl: 'pkg:golang/example.com/gw@3.0.0' },
            },
          },
        ],
      },
    ];
    doc.vulnerabilities[0].scores.push({
      products: ['PROD-GW-1'],
      cvss_v4: {
        version: '4.0',
        vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
      },
    });
    const res = validateDocument(JSON.stringify(doc, null, 2));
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

  it('catches CVSS score tampering mismatch and invalid embedded CVSS 4.0', () => {
    const bad = structuredClone(validCsaf) as any;
    bad.vulnerabilities[0].scores[0].cvss_v3.baseScore = 4.2;
    bad.vulnerabilities[0].scores.push({
      products: [],
      cvss_v4: { version: '4.0', vectorString: 'CVSS:4.0/INVALID' },
    });
    const res = validateDocument(JSON.stringify(bad));
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('CSAF_CVSS_SCORE_MISMATCH'));
    assert.ok(codes.has('CSAF_SCORE_MISSING_PRODUCTS'));
    assert.ok(codes.has('CVSS_BAD_METRIC_FORMAT'));
  });

  it('catches tracking date inversion, cyclic relationships, and self-relationship cycles', () => {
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
      {
        category: 'bogus_rel',
        product_reference: 'PROD-API-1',
        relates_to_product_reference: 'PROD-API-1',
        full_product_name: { product_id: 'REL-SELF', name: 'Self' },
      },
    ];
    const res = validateDocument(JSON.stringify(bad));
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('CSAF_DATE_INVERSION'));
    assert.ok(codes.has('CSAF_RELATIONSHIP_CYCLE'));
    assert.ok(codes.has('CSAF_SELF_RELATIONSHIP_CYCLE'));
    assert.ok(codes.has('CSAF_INVALID_RELATIONSHIP_CATEGORY'));
  });

  it('catches missing/invalid document, publisher, tracking, revision, branch, flag, and CVE fields', () => {
    const bad = {
      document: {
        csaf_version: '2.1',
        category: 'custom_profile',
        title: '',
        publisher: { category: 'unknown_cat', name: '', namespace: 'ftp://bad.example' },
        tracking: {
          id: '',
          status: 'archived',
          initial_release_date: '2026-02-29T00:00:00Z',
          current_release_date: '',
          revision_history: [
            { number: '1.0.0', date: '2026-05-02T00:00:00Z', summary: 'first' },
            { number: '1.0.0', date: '2026-05-01T00:00:00Z', summary: '' },
          ],
        },
      },
      product_tree: {
        branches: [
          { category: 'bad_branch', name: '', product: { product_id: 'P1', name: '', product_identification_helper: { purl: 'bad' } }, branches: 'nope' },
        ],
      },
      vulnerabilities: [
        {
          cve: 'NOT-A-CVE',
          flags: [{ label: 'bogus_flag', product_ids: ['MISSING'] }],
          product_status: { known_not_affected: ['P1'], known_affected: 'not-array' },
        },
      ],
    };
    const res = validateDocument(JSON.stringify(bad), { standard: 'csaf-2.0' });
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('CSAF_UNSUPPORTED_VERSION'));
    assert.ok(codes.has('CSAF_CUSTOM_CATEGORY'));
    assert.ok(codes.has('CSAF_MISSING_TITLE'));
    assert.ok(codes.has('CSAF_INVALID_PUBLISHER_CATEGORY'));
    assert.ok(codes.has('CSAF_MISSING_PUBLISHER_NAME'));
    assert.ok(codes.has('CSAF_INVALID_NAMESPACE_URL'));
    assert.ok(codes.has('CSAF_MISSING_TRACKING_ID'));
    assert.ok(codes.has('CSAF_INVALID_TRACKING_STATUS'));
    assert.ok(codes.has('CSAF_DUPLICATE_REVISION_NUMBER'));
    assert.ok(codes.has('CSAF_REVISION_DATE_OUT_OF_ORDER'));
    assert.ok(codes.has('CSAF_INVALID_BRANCH_CATEGORY'));
    assert.ok(codes.has('CSAF_INVALID_BRANCHES'));
    assert.ok(codes.has('CSAF_INVALID_CVE_ID'));
    assert.ok(codes.has('CSAF_INVALID_FLAG_LABEL'));
    assert.ok(codes.has('CSAF_INVALID_PRODUCT_STATUS_LIST'));
  });

  it('warns when CSAF VEX marks known_not_affected without a justification flag', () => {
    const doc = structuredClone(validCsaf);
    doc.vulnerabilities[0]!.flags = [];
    const res = validateDocument(JSON.stringify(doc));
    assert.equal(res.ok, true);
    assert.ok(res.diagnostics.some((d) => d.code === 'CSAF_VEX_MISSING_JUSTIFICATION' && d.severity === 'warning'));
  });

  it('rejects non-object root / missing document when forced to csaf-2.0', () => {
    const r1 = validateDocument('[]', { standard: 'csaf-2.0' });
    assert.equal(r1.ok, false);
    assert.ok(r1.diagnostics.some((d) => d.code === 'CSAF_ROOT_NOT_OBJECT'));

    const r2 = validateDocument('{"foo":1}', { standard: 'csaf-2.0' });
    assert.equal(r2.ok, false);
    assert.ok(r2.diagnostics.some((d) => d.code === 'CSAF_MISSING_DOCUMENT'));
  });

  it('reports ENGINE_UNKNOWN_STANDARD on unrecognized JSON object', () => {
    const res = validateDocument('{"hello":"world"}');
    assert.equal(res.ok, false);
    assert.equal(res.standard, 'unknown');
    assert.equal(res.diagnostics[0]?.code, 'ENGINE_UNKNOWN_STANDARD');
  });
});

describe('OpenEoX 1.0 lifecycle validation & evaluation', () => {
  it('evaluates all 5 lifecycle states across timeline boundaries', () => {
    const raw = JSON.stringify(validOpenEox);
    assert.equal((validateDocument(raw, { asOf: '2022-12-31T23:59:59Z' }).summary as OpenEoxSummary).evaluations[0]?.state, 'pre-release');
    assert.equal((validateDocument(raw, { asOf: '2024-01-01T00:00:00Z' }).summary as OpenEoxSummary).evaluations[0]?.state, 'general-availability');
    assert.equal((validateDocument(raw, { asOf: '2025-07-01T00:00:00Z' }).summary as OpenEoxSummary).evaluations[0]?.state, 'end-of-sales');
    assert.equal((validateDocument(raw, { asOf: '2026-07-01T00:00:00Z' }).summary as OpenEoxSummary).evaluations[0]?.state, 'end-of-security-support');

    const eol = validateDocument(raw, { asOf: '2026-12-20T00:00:00Z' });
    const ev = (eol.summary as OpenEoxSummary).evaluations[0];
    assert.equal(ev?.state, 'end-of-life');
    assert.equal(ev?.daysUntilEol, -19);
  });

  it('rejects chronological lifecycle inversions and malformed metadata', () => {
    const bad = {
      spec_version: '',
      records: [
        {
          product_id: 'P1',
          name: 'Prod 1',
          purl: 'not-a-purl',
          dates: {
            end_of_security_support: '2026-06-01T00:00:00Z',
            end_of_life: '2026-01-01T00:00:00Z',
            general_availability: 12345,
          },
        },
        { product_id: 'P1', name: 'Duplicate Prod' },
      ],
    };
    const res = validateDocument(JSON.stringify(bad), { standard: 'openeox-1.0', asOf: '2026-12-20T00:00:00Z' });
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('OPENEOX_MISSING_SPEC_VERSION'));
    assert.ok(codes.has('OPENEOX_DATE_ORDER_VIOLATION'));
    assert.ok(codes.has('OPENEOX_INVALID_DATE_TYPE'));
    assert.ok(codes.has('OPENEOX_DUPLICATE_PRODUCT_ID'));
    assert.ok(codes.has('PURL_BAD_SCHEME'));

    assert.ok(validateDocument('{"spec_version":"1.0","records":[]}', { standard: 'openeox-1.0' }).diagnostics.some((d) => d.code === 'OPENEOX_EMPTY_RECORDS'));
    assert.ok(validateDocument(JSON.stringify(validOpenEox), { asOf: 'not-a-date' }).diagnostics.some((d) => d.code === 'OPENEOX_INVALID_AS_OF'));
  });
});

describe('OpenVEX 0.2.0 validation', () => {
  it('accepts valid OpenVEX and rejects missing/invalid required fields', () => {
    assert.equal(validateDocument(JSON.stringify(validOpenVex)).ok, true);

    const bad = {
      '@context': 'https://example.com/bad',
      '@id': '',
      author: '',
      timestamp: '2025-02-29T00:00:00Z',
      statements: [
        {
          vulnerability: '',
          status: 'not_affected',
          justification: 'made_up_reason',
          products: [{ '@id': 'pkg:npm/lodash@1.0.0#../evil' }],
        },
        {
          vulnerability: { name: 'CVE-2026-9999' },
          status: 'affected',
          products: ['pkg:npm/valid@1.0.0'],
        },
        {
          vulnerability: { name: 'CVE-2026-8888' },
          status: 'bogus_status',
          products: ['p1'],
        },
      ],
    };
    const res = validateDocument(JSON.stringify(bad), { standard: 'openvex-0.2.0' });
    assert.equal(res.ok, false);
    const codes = new Set(res.diagnostics.map((d) => d.code));
    assert.ok(codes.has('OPENVEX_INVALID_CONTEXT'));
    assert.ok(codes.has('OPENVEX_MISSING_ID'));
    assert.ok(codes.has('OPENVEX_MISSING_AUTHOR'));
    assert.ok(codes.has('DATETIME_INVALID_DAY'));
    assert.ok(codes.has('OPENVEX_MISSING_VULNERABILITY'));
    assert.ok(codes.has('OPENVEX_INVALID_JUSTIFICATION'));
    assert.ok(codes.has('PURL_SUBPATH_TRAVERSAL'));
    assert.ok(codes.has('OPENVEX_MISSING_ACTION'));
    assert.ok(codes.has('OPENVEX_INVALID_STATUS'));
  });

  it('rejects not_affected without justification or impact_statement and empty statements', () => {
    const bad = structuredClone(validOpenVex) as any;
    delete bad.statements[0].justification;
    assert.ok(validateDocument(JSON.stringify(bad)).diagnostics.some((d) => d.code === 'OPENVEX_MISSING_JUSTIFICATION'));

    const empty = structuredClone(validOpenVex) as any;
    empty.statements = [];
    assert.ok(validateDocument(JSON.stringify(empty)).diagnostics.some((d) => d.code === 'OPENVEX_EMPTY_STATEMENTS'));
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

  it('flags divergence warning when fixed vs not_affected and passes clean reconciliation', () => {
    const vexFixed = structuredClone(validOpenVex) as any;
    vexFixed.statements[0].status = 'fixed';
    delete vexFixed.statements[0].justification;
    const div = reconcileDocuments([JSON.stringify(validOpenVex), JSON.stringify(vexFixed)], {
      asOf: '2026-12-20T00:00:00Z',
    });
    assert.equal(div.ok, true);
    assert.ok(div.conflicts.some((c) => c.code === 'RECONCILE_STATUS_DIVERGENCE' && c.severity === 'warning'));

    const clean = reconcileDocuments([JSON.stringify(validOpenVex)], { asOf: '2026-12-20T00:00:00Z' });
    assert.equal(clean.ok, true);
    assert.equal(clean.conflictCount, 0);
  });
});
