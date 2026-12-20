/**
 * Built-in spec-backed fixtures (clean & hostile adversarial inputs)
 * used by the live workbench so judges can reproduce every edge case in 1 click.
 */

export interface WorkbenchFixture {
  readonly id: string;
  readonly label: string;
  readonly tone: 'clean' | 'hostile';
  readonly standard: '' | 'csaf-2.0' | 'openeox-1.0' | 'openvex-0.2.0';
  readonly payload: string;
}

export const WORKBENCH_FIXTURES: readonly WorkbenchFixture[] = [
  {
    id: 'valid-csaf-vex',
    label: 'Valid CSAF 2.0 VEX',
    tone: 'clean',
    standard: 'csaf-2.0',
    payload: JSON.stringify(
      {
        document: {
          csaf_version: '2.0',
          category: 'csaf_vex',
          title: 'Edge Gateway Security Advisory',
          publisher: {
            category: 'vendor',
            name: 'AdviSpec Reference Corp',
            namespace: 'https://security.advispec.example',
          },
          tracking: {
            id: 'AS-SA-2026-0042',
            status: 'final',
            initial_release_date: '2026-12-01T09:00:00Z',
            current_release_date: '2026-12-10T14:30:00Z',
            revision_history: [
              { number: '1.0.0', date: '2026-12-01T09:00:00Z', summary: 'Initial publication' },
              { number: '1.1.0', date: '2026-12-10T14:30:00Z', summary: 'Confirmed VEX mitigation flags' },
            ],
          },
        },
        product_tree: {
          full_product_names: [
            {
              product_id: 'GW-API-24',
              name: 'Gateway API 2.4.0',
              product_identification_helper: { purl: 'pkg:npm/gateway-api@2.4.0' },
            },
            {
              product_id: 'GW-CLI-12',
              name: 'Gateway CLI 1.2.1',
              product_identification_helper: { purl: 'pkg:pypi/Gateway_CLI@1.2.1' },
            },
          ],
        },
        vulnerabilities: [
          {
            cve: 'CVE-2026-44109',
            title: 'Unbounded header parser memory spike',
            scores: [
              {
                products: ['GW-API-24'],
                cvss_v3: {
                  version: '3.1',
                  vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
                  baseScore: 7.5,
                },
              },
            ],
            flags: [{ label: 'component_not_present', product_ids: ['GW-CLI-12'] }],
            product_status: {
              known_affected: ['GW-API-24'],
              known_not_affected: ['GW-CLI-12'],
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: 'dup-key-attack',
    label: 'Duplicate-Key Differential',
    tone: 'hostile',
    standard: '',
    payload:
      '{\n' +
      '  "@context": "https://openvex.dev/ns/v0.2.0",\n' +
      '  "@id": "https://example.org/vex/dup-1",\n' +
      '  "author": "SecOps",\n' +
      '  "timestamp": "2026-12-18T12:00:00Z",\n' +
      '  "statements": [\n' +
      '    {\n' +
      '      "vulnerability": { "name": "CVE-2026-9001" },\n' +
      '      "products": ["pkg:npm/gateway-api@2.4.0"],\n' +
      '      "status": "not_affected",\n' +
      '      "status": "affected",\n' +
      '      "justification": "component_not_present"\n' +
      '    }\n' +
      '  ]\n' +
      '}',
  },
  {
    id: 'proto-bidi',
    label: 'Proto Pollution + BiDi',
    tone: 'hostile',
    standard: '',
    payload:
      '{\n' +
      '  "__proto__": { "isAdmin": true },\n' +
      '  "constructor": "gadget",\n' +
      '  "note": "verified-safe\u202Etxt.exe"\n' +
      '}',
  },
  {
    id: 'csaf-tampered',
    label: 'Tampered CVSS + Contradiction',
    tone: 'hostile',
    standard: 'csaf-2.0',
    payload: JSON.stringify(
      {
        document: {
          csaf_version: '2.0',
          category: 'csaf_vex',
          title: 'Tampered Advisory Fixture',
          publisher: { category: 'vendor', name: 'Vendor', namespace: 'https://vendor.example' },
          tracking: {
            id: 'V-2026-999',
            status: 'final',
            initial_release_date: '2026-12-10T00:00:00Z',
            current_release_date: '2026-12-01T00:00:00Z',
            revision_history: [{ number: '1.0', date: '2026-12-10T00:00:00Z', summary: 'Init' }],
          },
        },
        product_tree: {
          full_product_names: [
            { product_id: 'P1', name: 'Service A', product_identification_helper: { purl: 'pkg:npm/svc-a@1.0.0' } },
          ],
        },
        vulnerabilities: [
          {
            cve: 'CVE-2026-7777',
            scores: [
              {
                products: ['P1'],
                cvss_v3: {
                  version: '3.1',
                  vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                  baseScore: 4.1,
                },
              },
            ],
            product_status: {
              known_affected: ['P1', 'P-MISSING'],
              known_not_affected: ['P1'],
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: 'openeox-leap-trap',
    label: 'OpenEoX Inversion + Feb 29',
    tone: 'hostile',
    standard: 'openeox-1.0',
    payload: JSON.stringify(
      {
        spec_version: '1.0',
        records: [
          {
            product_id: 'LEGACY-GW',
            name: 'Legacy Gateway 1.x',
            purl: 'pkg:npm/legacy-gw@1.9.0',
            dates: {
              general_availability: '2025-02-29T00:00:00Z',
              end_of_security_support: '2026-08-01T00:00:00Z',
              end_of_life: '2026-01-01T00:00:00Z',
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: 'depth-dos',
    label: 'Nesting Bomb (Depth 80)',
    tone: 'hostile',
    standard: '',
    payload: '{"a":'.repeat(80) + '1' + '}'.repeat(80),
  },
];

export const RECONCILE_DEFAULT_CSAF = JSON.stringify(
  {
    document: {
      csaf_version: '2.0',
      category: 'csaf_security_advisory',
      title: 'Gateway API Vulnerability Advisory',
      publisher: { category: 'vendor', name: 'Example Vendor', namespace: 'https://vendor.example' },
      tracking: {
        id: 'ADV-2026-101',
        status: 'final',
        initial_release_date: '2026-12-01T00:00:00Z',
        current_release_date: '2026-12-05T00:00:00Z',
        revision_history: [{ number: '1.0.0', date: '2026-12-01T00:00:00Z', summary: 'Initial' }],
      },
    },
    product_tree: {
      full_product_names: [
        {
          product_id: 'GW-1',
          name: 'Gateway API 1.4.0',
          product_identification_helper: { purl: 'pkg:npm/gateway-api@1.4.0' },
        },
      ],
    },
    vulnerabilities: [
      {
        cve: 'CVE-2026-12345',
        scores: [
          {
            products: ['GW-1'],
            cvss_v3: {
              version: '3.1',
              vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
              baseScore: 10.0,
            },
          },
        ],
        product_status: { known_affected: ['GW-1'] },
      },
    ],
  },
  null,
  2,
);

export const RECONCILE_DEFAULT_OPENVEX = JSON.stringify(
  {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': 'https://downstream.example/vex/2026-09',
    author: 'Downstream Maintainer',
    timestamp: '2026-12-10T00:00:00Z',
    statements: [
      {
        vulnerability: { name: 'CVE-2026-12345' },
        products: ['pkg:npm/gateway-api@1.4.0'],
        status: 'not_affected',
        justification: 'vulnerable_code_not_in_execute_path',
      },
    ],
  },
  null,
  2,
);

export const RECONCILE_DEFAULT_OPENEOX = JSON.stringify(
  {
    spec_version: '1.0',
    records: [
      {
        product_id: 'GW-1',
        name: 'Gateway API 1.4.0',
        purl: 'pkg:npm/gateway-api@1.4.0',
        dates: {
          general_availability: '2023-01-01T00:00:00Z',
          end_of_sales: '2025-06-01T00:00:00Z',
          end_of_security_support: '2026-06-01T00:00:00Z',
          end_of_life: '2026-12-01T00:00:00Z',
        },
      },
    ],
  },
  null,
  2,
);
