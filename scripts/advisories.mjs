// Refreshes src/engine/deps/advisories.ts from the public OSV database. Run it with `npm run advisories`.
//
// This is a maintainer tool. It needs a network and sends only the package names listed below.
// QrypSol itself never runs it: scans use the table that is checked in.
import { writeFile } from 'node:fs/promises';

const PACKAGES = {
  npm: [
    'browserify-sign', 'cipher-base', 'crypto-js', 'elliptic', 'express-jwt', 'hawk', 'http-signature', 'jose', 'jsonwebtoken', 'jsrsasign', 'jws', 'jwt-simple',
    'keypair', 'node-forge', 'node-jose', 'openpgp', 'pbkdf2', 'secp256k1', 'sha.js', 'sjcl', 'ssh2', 'sshpk', 'xml-crypto',
  ],
  PyPI: [
    'authlib', 'cryptography', 'ecdsa', 'fastecdsa', 'jwcrypto', 'm2crypto', 'paramiko', 'pycrypto', 'pycryptodome', 'pycryptodomex', 'pyjwt', 'pynacl', 'pyopenssl', 'pysha3',
    'python-jose', 'python-jwt', 'rsa', 'tlslite-ng',
  ],
  Go: [
    'github.com/cloudflare/circl', 'github.com/dgrijalva/jwt-go', 'github.com/go-jose/go-jose/v3', 'github.com/go-jose/go-jose/v4', 'github.com/golang-jwt/jwt', 'github.com/golang-jwt/jwt/v4',
    'github.com/golang-jwt/jwt/v5', 'github.com/lestrrat-go/jwx', 'github.com/lestrrat-go/jwx/v2', 'github.com/square/go-jose', 'golang.org/x/crypto', 'gopkg.in/square/go-jose.v2',
  ],
  'crates.io': [
    'curve25519-dalek', 'ed25519-dalek', 'jsonwebtoken', 'libcrux-ml-kem', 'libsecp256k1', 'ml-dsa', 'openssl', 'oqs', 'orion', 'pqc_kyber', 'pqcrypto-dilithium', 'pqcrypto-mldsa',
    'pqcrypto-mlkem', 'ring', 'rsa', 'rust-crypto', 'rustls', 'secp256k1', 'sodiumoxide',
  ],
};
const SEVERITY = { CRITICAL: 'CRITICAL', HIGH: 'HIGH', MODERATE: 'MEDIUM', MEDIUM: 'MEDIUM', LOW: 'LOW' };
const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const normalize = (ecosystem, name) => (ecosystem === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name);
const rank = (id) => (id.startsWith('CVE-') ? 0 : id.startsWith('GHSA-') ? 1 : 2);

/** `<1.2.0 || >=2.0.0 <2.0.4`. An empty string means every version. */
function affectedRanges(vulnerability, ecosystem, name) {
  const parts = [];
  for (const affected of vulnerability.affected ?? []) {
    if (normalize(ecosystem, affected.package?.name ?? '') !== name) continue;
    for (const { type, events } of affected.ranges ?? []) {
      if (type === 'GIT') continue;
      let start = '';
      let open = false;
      for (const event of events) {
        if (event.introduced !== undefined) {
          start = /^0(\.0\.0(-0)?)?$/.test(event.introduced) ? '' : `>=${event.introduced}`;
          open = true;
        }
        const end = event.fixed ? `<${event.fixed}` : event.last_affected ? `<=${event.last_affected}` : '';
        if (end) {
          parts.push(`${start} ${end}`.trim());
          open = false;
        }
      }
      if (open) parts.push(start || '*');
    }
  }
  return [...new Set(parts)];
}

async function advisoriesFor(ecosystem, name) {
  const response = await fetch('https://api.osv.dev/v1/query', { method: 'POST', body: JSON.stringify({ package: { ecosystem, name } }) });
  if (!response.ok) throw new Error(`OSV answered ${response.status} for ${name}`);
  const { vulns = [] } = await response.json();
  // One problem is often published by several databases. Entries that share an ID belong together.
  const groups = [];
  for (const vulnerability of vulns) {
    if (vulnerability.withdrawn) continue;
    const ids = new Set([vulnerability.id, ...(vulnerability.aliases ?? [])]);
    const same = groups.filter((group) => [...ids].some((id) => group.ids.has(id)));
    for (const group of same) {
      groups.splice(groups.indexOf(group), 1);
      for (const id of group.ids) ids.add(id);
    }
    groups.push({ ids, members: [...same.flatMap((group) => group.members), vulnerability] });
  }
  const rows = [];
  for (const { ids, members } of groups) {
    const [id] = [...ids].filter((candidate) => /^(CVE|GHSA|RUSTSEC|GO|PYSEC)-/.test(candidate)).sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : 1));
    const best = members.find((member) => member.database_specific?.severity) ?? members[0];
    const summary = (best.summary ?? best.details ?? '').replace(/\s+/g, ' ').trim();
    // Maintenance notices are not vulnerabilities. packages.ts covers them.
    if (/unmaintained|is deprecated|Replaced by|no longer maintained/i.test(summary)) continue;
    const ranges = affectedRanges(best, ecosystem, name);
    if (ranges.length === 0) continue;
    rows.push([id, SEVERITY[best.database_specific?.severity] ?? 'MEDIUM', ranges.includes('*') ? '*' : ranges.join(' || '), summary.length > 110 ? `${summary.slice(0, 109).trimEnd()}…` : summary]);
  }
  return rows.sort((a, b) => ORDER.indexOf(a[1]) - ORDER.indexOf(b[1]) || (a[0] < b[0] ? 1 : -1));
}

const jobs = Object.entries(PACKAGES).flatMap(([ecosystem, names]) => names.map((name) => ({ ecosystem, name, rows: [] })));
const queue = [...jobs];
await Promise.all(
  Array.from({ length: 8 }, async () => {
    for (let job = queue.shift(); job; job = queue.shift()) job.rows = await advisoriesFor(job.ecosystem, job.name);
  }),
);

const quote = (text) => `'${text.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
const out = [
  '// Generated by scripts/advisories.mjs from https://osv.dev. Do not edit by hand.',
  '// Sources: GitHub Advisory Database, PyPA and Go vulnerability databases (CC BY 4.0), RustSec (CC0).',
  "import type { Severity } from '../types.js';",
  '',
  `export const ADVISORIES_DATE = '${new Date().toISOString().slice(0, 10)}';`,
  '',
  '/** ID, severity, affected versions, summary. */',
  'export type Advisory = readonly [id: string, severity: Severity, affected: string, summary: string];',
  '',
  'export const ADVISORIES: Record<string, Record<string, readonly Advisory[]>> = {',
];
for (const ecosystem of Object.keys(PACKAGES)) {
  out.push(`  ${quote(ecosystem)}: {`);
  for (const { name, rows } of jobs.filter((job) => job.ecosystem === ecosystem)) {
    if (rows.length === 0) continue;
    out.push(`    ${quote(name)}: [`, ...rows.map((row) => `      [${row.map(quote).join(', ')}],`), '    ],');
  }
  out.push('  },');
}
out.push('};', '');
await writeFile(new URL('../src/engine/deps/advisories.ts', import.meta.url), out.join('\n'));
console.log(`Wrote ${jobs.reduce((sum, job) => sum + job.rows.length, 0)} advisories for ${jobs.filter((job) => job.rows.length > 0).length} packages.`);
