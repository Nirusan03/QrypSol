import { controlsFor } from '../compliance/mapping.js';
import { transitionFor } from '../compliance/nist.js';
import type { Posture } from '../compliance/posture.js';
import { sha256 } from '../engine/hash.js';
import { ALGORITHMS, nistLevelFor } from '../engine/algorithms.js';
import type { RuleId } from '../engine/rules/catalog.js';
import { ruleForAsset } from '../engine/rules/collector.js';
import type { AlgorithmId, CryptoAsset, CryptoLibrary, CryptoUsage, LibraryStatus, QuantumStatus, ScanResult } from '../engine/types.js';
import { VERSION } from '../version.js';

/** All uses of one algorithm, merged. Shared by the CBOM file and the HTML report. */
export interface AssetGroup {
  name: string;
  algorithm: AlgorithmId;
  parameter?: string;
  family: string;
  status: QuantumStatus;
  replacement?: string;
  note?: string;
  nistLevel: number;
  usages: CryptoUsage[];
  locations: { file: string; line: number }[];
}

const STATUS_ORDER: QuantumStatus[] = ['vulnerable', 'weak', 'quantum-safe'];

export function groupAssets(assets: readonly CryptoAsset[]): AssetGroup[] {
  const groups = new Map<string, AssetGroup>();
  for (const asset of assets) {
    const info = ALGORITHMS[asset.algorithm];
    const key = `${asset.algorithm}\0${asset.name}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        name: asset.name,
        algorithm: asset.algorithm,
        ...(asset.parameter === undefined ? {} : { parameter: asset.parameter }),
        family: info.family,
        status: info.status,
        ...(info.replacement ? { replacement: info.replacement } : {}),
        ...(info.note ? { note: info.note } : {}),
        nistLevel: nistLevelFor(asset.algorithm, asset.parameter),
        usages: [],
        locations: [],
      };
      groups.set(key, group);
    }
    if (!group.usages.includes(asset.usage)) group.usages.push(asset.usage);
    if (!group.locations.some((place) => place.file === asset.file && place.line === asset.line)) {
      group.locations.push({ file: asset.file, line: asset.line });
    }
  }
  return [...groups.values()].sort(
    (a, b) =>
      STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) ||
      b.locations.length - a.locations.length ||
      (a.name < b.name ? -1 : 1),
  );
}

const CRYPTO_FUNCTIONS: Record<CryptoUsage, string> = {
  keygen: 'keygen',
  sign: 'sign',
  encrypt: 'encrypt',
  'key-exchange': 'keyderive',
  digest: 'digest',
  mac: 'tag',
  kdf: 'keyderive',
  cipher: 'encrypt',
  protocol: 'other',
  certificate: 'verify',
  library: 'other',
};

export const slug = (value: string): string => value.toLowerCase().replace(/[^a-z0-9.]+/g, '-').replace(/^-|-$/g, '');

export function cryptoProperties(group: AssetGroup): object {
  if (group.usages.includes('protocol')) {
    return {
      assetType: 'protocol',
      protocolProperties: { type: group.name.startsWith('TLS') ? 'tls' : 'other', version: group.name.replace(/^(TLS |SSLv)/, '') },
    };
  }
  const curve = /^(P-\d+|secp\w+)$/i.test(group.parameter ?? '') ? group.parameter : undefined;
  return {
    assetType: 'algorithm',
    algorithmProperties: {
      primitive: group.algorithm === 'RSA' && group.usages.every((usage) => usage === 'sign') ? 'signature' : ALGORITHMS[group.algorithm].primitive,
      ...(curve ? { curve } : group.parameter ? { parameterSetIdentifier: group.parameter } : {}),
      cryptoFunctions: [...new Set(group.usages.map((usage) => CRYPTO_FUNCTIONS[usage]))],
      nistQuantumSecurityLevel: group.nistLevel,
    },
  };
}

/** The same package at the same version, merged across manifests. */
export function groupLibraries(libraries: readonly CryptoLibrary[]): { library: CryptoLibrary; locations: { file: string; line: number }[] }[] {
  const groups = new Map<string, { library: CryptoLibrary; locations: { file: string; line: number }[] }>();
  for (const library of libraries) {
    const group = groups.get(library.purl) ?? { library, locations: [] };
    if (!group.locations.some((place) => place.file === library.file && place.line === library.line)) group.locations.push({ file: library.file, line: library.line });
    groups.set(library.purl, group);
  }
  return [...groups.values()];
}

const LIBRARY_RULES: Record<LibraryStatus, readonly RuleId[]> = {
  unmaintained: ['deps/unmaintained'],
  broken: ['deps/broken-algorithm'],
  classical: ['deps/quantum-vulnerable'],
  review: [],
  'post-quantum': [],
};

/** The controls a component counts against, and the NIST dates for its algorithm. */
function controlProperties(rules: readonly (RuleId | null)[], subject: string, posture: Posture, now: Date): { name: string; value: string }[] {
  const known = [...new Set(rules)].filter((rule) => rule !== null);
  return posture.frameworks.flatMap(({ id }) => {
    const ids = [...new Set(known.flatMap((rule) => controlsFor(rule, subject, now)[id]))].sort();
    if (ids.length === 0) return [];
    const mapped = { name: `qrypsol:compliance:${id}`, value: ids.join(', ') };
    if (id !== 'nist') return [mapped];
    const [transition] = known.flatMap((rule) => transitionFor(rule, subject, now) ?? []);
    if (!transition) return [mapped];
    const { status, deprecatedAfter, disallowedAfter } = transition;
    const targets = [...new Set(known.flatMap((rule) => transitionFor(rule, subject, now)?.targets ?? []))].sort();
    return [
      mapped,
      { name: 'qrypsol:compliance:nist:status', value: status },
      ...(deprecatedAfter ? [{ name: 'qrypsol:compliance:nist:deprecatedAfter', value: String(deprecatedAfter) }] : []),
      ...(disallowedAfter ? [{ name: 'qrypsol:compliance:nist:disallowedAfter', value: String(disallowedAfter) }] : []),
      { name: 'qrypsol:compliance:nist:target', value: targets.join(', ') },
    ];
  });
}

/** Identifies an algorithm inside a CBOM. */
export const assetRef = ({ algorithm, name }: Pick<CryptoAsset, 'algorithm' | 'name'>): string => `crypto:${slug(algorithm)}:${slug(name)}`;

/** Builds a CycloneDX 1.6 document. QrypSol-specific facts go into `qrypsol:` properties. */
export function buildCbom(result: ScanResult): object {
  const now = new Date(result.scannedAt);
  const posture = result.compliance;
  const root = `target:${slug(result.target) || 'project'}`;
  const algorithms = groupAssets(result.assets).map((group) => ({
    type: 'cryptographic-asset',
    'bom-ref': assetRef(group),
    name: group.name,
    cryptoProperties: cryptoProperties(group),
    evidence: {
      occurrences: group.locations.map(({ file, line }) => ({ location: file, line })),
    },
    properties: [
      { name: 'qrypsol:algorithmFamily', value: group.family },
      { name: 'qrypsol:quantumStatus', value: group.status },
      ...(group.replacement ? [{ name: 'qrypsol:nistReplacement', value: group.replacement }] : []),
      ...(group.note ? [{ name: 'qrypsol:note', value: group.note }] : []),
      { name: 'qrypsol:usage', value: group.usages.join(', ') },
      ...(posture ? controlProperties(group.usages.map((usage) => ruleForAsset({ ...group, usage })), group.name, posture, now) : []),
      ...group.locations.map(({ file, line }) => ({ name: 'qrypsol:location', value: `${file}:${line}` })),
    ],
  }));

  const packages = groupLibraries(result.libraries);
  const libraries = packages.map(({ library, locations }) => ({
    type: 'library',
    'bom-ref': library.purl,
    name: library.name,
    ...(library.version ? { version: library.version } : {}),
    purl: library.purl,
    evidence: { occurrences: locations.map(({ file, line }) => ({ location: file, line })) },
    properties: [
      { name: 'qrypsol:ecosystem', value: library.ecosystem },
      { name: 'qrypsol:libraryStatus', value: library.status },
      ...(library.version || !library.spec || /[/@]/.test(library.spec) ? [] : [{ name: 'qrypsol:versionRange', value: library.spec }]),
      ...(library.use ? [{ name: 'qrypsol:migrationTarget', value: library.use }] : []),
      ...library.advisories.map((id) => ({ name: 'qrypsol:advisory', value: id })),
      ...(posture ? controlProperties([...LIBRARY_RULES[library.status], ...(library.advisories.length > 0 ? (['deps/vulnerable-version'] as const) : [])], library.name, posture, now) : []),
    ],
  }));
  const provides = packages.flatMap(({ library }) => {
    const refs = algorithms.filter((algorithm) => library.algorithms.includes(algorithm.name)).map((algorithm) => algorithm['bom-ref']);
    return refs.length > 0 ? [{ ref: library.purl, provides: refs }] : [];
  });
  const components = [...algorithms, ...libraries];

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${uuidFor(result)}`,
    version: 1,
    metadata: {
      timestamp: result.scannedAt,
      tools: { components: [{ type: 'application', name: 'qrypsol', version: VERSION }] },
      component: { type: 'application', 'bom-ref': root, name: result.target },
      properties: [
        { name: 'qrypsol:quantumReadinessScore', value: String(result.scores.quantum.score) },
        { name: 'qrypsol:quantumReadinessGrade', value: result.scores.quantum.grade },
        ...(posture?.frameworks ?? []).flatMap(({ id, controls }) =>
          controls.map((control) => ({ name: `qrypsol:compliance:${id}:${control.id}`, value: control.status === 'not-assessed' ? 'not assessed' : `${control.status}, ${control.total} ${control.total === 1 ? 'finding' : 'findings'}` })),
        ),
      ],
    },
    components,
    dependencies: [{ ref: root, dependsOn: components.map((component) => component['bom-ref']) }, ...provides],
  };
}

const uuidFor = (result: ScanResult): string => uuidOf(JSON.stringify([result.target, result.scannedAt, result.assets, result.libraries]));

/** RFC 9562 version 8 UUID derived from a text, so the same result gives the same serial number. */
export function uuidOf(text: string): string {
  const hash = sha256(text);
  const variant = ((parseInt(hash[16] as string, 16) & 0x3) | 0x8).toString(16);
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-8${hash.slice(13, 16)}-${variant}${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}
