import type { CertRun } from '../certs/audit.js';
import type { CertItem } from '../certs/read.js';
import { ALGORITHMS, classifyKeyType, nistLevelFor } from '../engine/algorithms.js';
import type { CryptoAsset } from '../engine/types.js';
import { VERSION } from '../version.js';
import { assetRef, cryptoProperties, groupAssets, slug, uuidOf } from './cbom.js';

type Component = { type: string; 'bom-ref': string; name: string; [key: string]: unknown };

const place = ({ file, line }: CertItem): { location: string; line: number } => ({ location: file, line });
const signatureRef = (name: string): string => `crypto:signature:${slug(name)}`;
const keyRef = (kind: 'public-key' | 'private-key', id: string): string => `key:${kind}:${id.slice(0, 40)}`;

/** Signature algorithms are components of their own, because a certificate names one next to the kind of its key. */
function signatureComponent(name: string): Component {
  const postQuantum = classifyKeyType(name);
  return {
    type: 'cryptographic-asset',
    'bom-ref': signatureRef(name),
    name,
    cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature', cryptoFunctions: ['sign', 'verify'], nistQuantumSecurityLevel: postQuantum ? nistLevelFor(postQuantum.algorithm, postQuantum.parameter) : 0 } },
  };
}

/** A CycloneDX 1.6 document with every certificate and key. It holds fingerprints, and never a private key or the comment of an SSH key. */
export function buildCertCbom(run: CertRun): object {
  const assets: CryptoAsset[] = run.items.flatMap(({ kind, key, file, line }) => (key ? [{ ...key, usage: kind === 'certificate' ? 'certificate' : 'keygen', file, line } as CryptoAsset] : []));
  const algorithms: Component[] = groupAssets(assets).map((group) => ({
    type: 'cryptographic-asset',
    'bom-ref': assetRef(group),
    name: group.name,
    cryptoProperties: cryptoProperties(group),
    properties: [
      { name: 'qrypsol:quantumStatus', value: group.status },
      ...(group.replacement ? [{ name: 'qrypsol:nistReplacement', value: group.replacement }] : []),
    ],
  }));

  const components = new Map<string, Component & { evidence?: { occurrences: object[] } }>();
  /** The same certificate or key in several files is one component with several places. */
  const add = (component: Component, item: CertItem): void => {
    const known = components.get(component['bom-ref']);
    if (known) known.evidence?.occurrences.push(place(item));
    else components.set(component['bom-ref'], { ...component, evidence: { occurrences: [place(item)] } });
  };
  const material = (kind: 'public-key' | 'private-key', id: string, { key, format, encrypted }: CertItem): Component => ({
    type: 'cryptographic-asset',
    'bom-ref': keyRef(kind, id),
    name: `${key?.name ?? 'Unknown'} ${kind.replace('-', ' ')}`,
    cryptoProperties: {
      assetType: 'related-crypto-material',
      relatedCryptoMaterialProperties: {
        type: kind,
        id,
        ...(key ? { algorithmRef: assetRef(key) } : {}),
        ...(key?.algorithm === 'RSA' && key.parameter ? { size: Number(key.parameter) } : {}),
        format,
        ...(encrypted ? { securedBy: { mechanism: 'Password' } } : {}),
      },
    },
    ...(key ? { properties: [{ name: 'qrypsol:quantumStatus', value: ALGORITHMS[key.algorithm].status }] } : {}),
  });

  const signatures = new Set<string>();
  run.items.forEach((item, index) => {
    const { certificate, fingerprint } = item;
    if (!certificate) {
      // A key with a password shows nothing that could tell it from another one.
      const kind = item.kind === 'private-key' ? 'private-key' : 'public-key';
      add(material(kind, fingerprint ?? `unread-${index + 1}`, item), item);
      return;
    }
    signatures.add(certificate.signature.name);
    add(material('public-key', certificate.keyFingerprint, item), item);
    add(
      {
        type: 'cryptographic-asset',
        'bom-ref': `certificate:${(fingerprint ?? String(index)).slice(0, 40)}`,
        name: certificate.name,
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: certificate.subject,
            issuerName: certificate.issuer,
            notValidBefore: certificate.notBefore.toISOString(),
            notValidAfter: certificate.notAfter.toISOString(),
            signatureAlgorithmRef: signatureRef(certificate.signature.name),
            subjectPublicKeyRef: keyRef('public-key', certificate.keyFingerprint),
            certificateFormat: 'X.509',
          },
        },
        properties: [
          { name: 'qrypsol:sha256', value: fingerprint ?? '' },
          { name: 'qrypsol:serialNumber', value: certificate.serial },
          { name: 'qrypsol:selfSigned', value: String(certificate.selfSigned) },
        ],
      },
      item,
    );
  });

  const all = [...algorithms, ...[...signatures].sort().map(signatureComponent), ...components.values()];
  const root = `target:${slug(run.target) || 'project'}`;
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${uuidOf(JSON.stringify([run.target, run.scannedAt, run.items]))}`,
    version: 1,
    metadata: { timestamp: run.scannedAt, tools: { components: [{ type: 'application', name: 'qrypsol', version: VERSION }] }, component: { type: 'application', 'bom-ref': root, name: run.target } },
    components: all,
    dependencies: [{ ref: root, dependsOn: all.map((component) => component['bom-ref']) }],
  };
}
