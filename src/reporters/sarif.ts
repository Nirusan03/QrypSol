import { ruleMeta } from '../engine/rules/catalog.js';
import { type Finding, type ScanResult, SEVERITIES, type Severity } from '../engine/types.js';
import { VERSION } from '../version.js';
import { coverageNotes } from './notes.js';

const HOMEPAGE = 'https://github.com/Nirusan03/QrypSol';

/** GitHub rejects a file with more results in one run. */
const MAX_RESULTS = 25_000;

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note' };
/** GitHub shows above 9.0 as critical, from 7.0 as high, from 4.0 as medium and below that as low. */
const SECURITY_SEVERITY: Record<Severity, string> = { CRITICAL: '9.5', HIGH: '8.0', MEDIUM: '5.5', LOW: '2.5' };

export interface SarifOptions {
  /** Path from the repository root to the scanned folder. GitHub needs file paths that start at the repository root. */
  base?: string;
}

const pascalCase = (id: string): string => id.replace(/(?:^|[^a-zA-Z0-9]+)([a-zA-Z0-9])/g, (_, ch: string) => ch.toUpperCase());

/** `CWE-79` becomes `external/cwe/cwe-079`, the form CodeQL uses. Standards come from the rule text, so they cannot drift from it. */
function ruleTags(ruleId: string): string[] {
  const { category, cwe, why, replacement = '', fix } = ruleMeta(ruleId);
  const text = [why, replacement, ...fix].join(' ');
  const standards = [...text.matchAll(/\b(FIPS|NIST IR|RFC) (\d{3,5})\b/g)].map(([, body = '', number]) =>
    body === 'RFC' ? `rfc-${number}` : `nist/${body === 'FIPS' ? 'fips' : 'ir'}-${number}`,
  );
  return [
    'security',
    category === 'quantum' ? 'post-quantum' : ruleId.startsWith('secret/') ? 'secrets' : 'misconfiguration',
    ...(cwe ? [`external/cwe/cwe-${cwe.replace(/\D/g, '').padStart(3, '0')}`] : []),
    ...new Set(standards),
  ].slice(0, 10);
}

/** `worst` is the most severe finding of this rule in the run. GitHub reads severity from the rule, not from each result. */
function ruleDescriptor(ruleId: string, worst: Severity): object {
  const meta = ruleMeta(ruleId);
  const steps = meta.fix.map((step, index) => `${index + 1}. ${step}`).join('\n');
  const target = meta.replacement ? `Target: ${meta.replacement}` : '';
  return {
    id: ruleId,
    name: pascalCase(ruleId),
    shortDescription: { text: meta.title },
    fullDescription: { text: meta.why },
    help: {
      text: [meta.why, target, steps].filter(Boolean).join('\n\n'),
      markdown: [meta.why, target && `**${target}**`, `**How to fix it**\n\n${steps}`].filter(Boolean).join('\n\n'),
    },
    helpUri: `${HOMEPAGE}#what-it-detects`,
    defaultConfiguration: { level: LEVEL[worst] },
    properties: {
      tags: ruleTags(ruleId),
      precision: ruleId === 'secret/generic' ? 'medium' : 'high',
      'security-severity': SECURITY_SEVERITY[worst],
    },
  };
}

/** Equal lines in one file are numbered, because every result needs its own fingerprint. */
function fingerprint(finding: Finding, seen: Map<string, number>): string {
  const count = (seen.get(finding.fingerprint) ?? 0) + 1;
  seen.set(finding.fingerprint, count);
  return `${finding.fingerprint}:${count}`;
}

/** Builds a SARIF 2.1.0 log. Snippets are already redacted by the engine. */
export function buildSarif(result: ScanResult, { base = '' }: SarifOptions = {}): object {
  const findings = result.findings.slice(0, MAX_RESULTS);
  const worst = new Map<string, Severity>();
  for (const { ruleId, severity } of findings) {
    const known = worst.get(ruleId);
    if (!known || SEVERITIES.indexOf(severity) < SEVERITIES.indexOf(known)) worst.set(ruleId, severity);
  }
  const ruleIds = [...worst.keys()].sort();
  const ruleIndex = new Map(ruleIds.map((id, index) => [id, index]));
  const seen = new Map<string, number>();

  const results = findings.map((finding) => {
    const { snippet } = finding;
    const subject = finding.subject ? ` (${finding.subject})` : '';
    const uri = [...base.split('/'), ...finding.file.split('/')].filter(Boolean).map(encodeURIComponent).join('/');
    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndex.get(finding.ruleId),
      level: LEVEL[finding.severity],
      message: { text: `${finding.title}${subject}. ${finding.why}${finding.replacement ? ` Move to ${finding.replacement}.` : ''}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri, uriBaseId: '%SRCROOT%' },
            region: { startLine: finding.line, snippet: { text: snippet.lines[snippet.highlight - snippet.startLine] ?? '' } },
            ...(snippet.lines.length > 1
              ? { contextRegion: { startLine: snippet.startLine, endLine: snippet.startLine + snippet.lines.length - 1, snippet: { text: snippet.lines.join('\n') } } }
              : {}),
          },
        },
      ],
      partialFingerprints: { 'qrypsolFinding/v1': fingerprint(finding, seen) },
      properties: { severity: finding.severity, category: finding.category, ...(finding.subject ? { subject: finding.subject } : {}) },
    };
  });

  const notes = coverageNotes(result);
  const dropped = result.findings.length - findings.length;
  if (dropped > 0) notes.push(`${dropped} less severe findings are left out, because GitHub accepts at most ${MAX_RESULTS} results.`);
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'QrypSol',
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: HOMEPAGE,
            rules: ruleIds.map((id) => ruleDescriptor(id, worst.get(id) as Severity)),
          },
        },
        // The absolute path stays out of the file, because it can contain a user name.
        originalUriBaseIds: { '%SRCROOT%': { description: { text: 'The root of the repository.' } } },
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: result.scannedAt,
            toolExecutionNotifications: notes.map((text) => ({ level: 'note', message: { text } })),
          },
        ],
        columnKind: 'utf16CodeUnits',
        results,
      },
    ],
  };
}
