import path from 'node:path';
import { UserError } from '../engine/errors.js';
import { harden } from '../engine/iac/index.js';
import { scan } from '../engine/index.js';
import { probe } from '../engine/probe.js';
import { severityRank } from '../engine/scorer.js';
import { type Finding, SEVERITIES, type Severity } from '../engine/types.js';
import { buildCbom } from '../reporters/cbom.js';
import { coverageNotes } from '../reporters/notes.js';
import type { Tool } from './server.js';

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const LEVELS = ['critical', 'high', 'medium', 'low'] as const;

const PATH = { type: 'string', minLength: 1, description: 'Absolute path of a project folder, a .zip archive or a single file on this machine.' } as const;
const LIMIT = { type: 'integer', minimum: 1, maximum: 500, default: 50, description: 'The most findings to return. The worst come first, and `omitted` says how many were left out.' } as const;
const MIN_SEVERITY = { type: 'string', enum: LEVELS, default: 'low', description: 'Leaves out findings that are less severe than this.' } as const;

// Building blocks for the output schemas. Objects that QrypSol builds itself are closed.
const text = (description: string): object => ({ type: 'string', description });
const count = { type: 'integer', minimum: 0 };
const list = (items: object): object => ({ type: 'array', items });
const object = (properties: Record<string, object>, optional: readonly string[] = []): object => ({
  type: 'object',
  properties,
  required: Object.keys(properties).filter((name) => !optional.includes(name)),
  additionalProperties: false,
});

const FINDING = object(
  {
    id: text('Short ID, stable while the finding stays on its line.'),
    ruleId: text('Rule that matched. A comment with `qrypsol-ignore <ruleId>` on the line above hides a false alarm.'),
    severity: { type: 'string', enum: SEVERITIES },
    category: { type: 'string', enum: ['security', 'quantum'] },
    title: text('What is wrong.'),
    subject: text('What matched, for example RSA-2048.'),
    file: text('Path relative to the scanned folder, or the file name.'),
    line: { type: 'integer', minimum: 1 },
    code: text('The line in question. Detected secrets are redacted.'),
    why: text('Why it matters.'),
    replacement: text('What to move to.'),
    fix: { ...list({ type: 'string' }), description: 'Steps to fix it.' },
    example: text('Corrected settings for this place.'),
    cwe: text('Weakness ID.'),
  },
  ['subject', 'replacement', 'example', 'cwe'],
);
const COUNTS = object({ critical: count, high: count, medium: count, low: count, total: count });
const GRADE = object({ score: { type: 'integer', minimum: 0, maximum: 100 }, grade: text('From A+ to F.') });
const NOTES = { ...list({ type: 'string' }), description: 'What the result does not cover.' };
const OMITTED = { ...count, description: 'Findings left out because of limit or minSeverity.' };

function describeFinding({ snippet, id, ruleId, severity, category, title, subject, file, line, why, replacement, fix, example, cwe }: Finding): object {
  return {
    id,
    ruleId,
    severity,
    category,
    title,
    ...(subject ? { subject } : {}),
    file,
    line,
    code: snippet.lines[snippet.highlight - snippet.startLine] ?? '',
    why,
    ...(replacement ? { replacement } : {}),
    fix: [...fix],
    ...(example ? { example } : {}),
    ...(cwe ? { cwe } : {}),
  };
}

function summarize(findings: readonly Finding[], args: Record<string, unknown>): { counts: object; findings: object[]; omitted: number } {
  const { limit = LIMIT.default, minSeverity = MIN_SEVERITY.default } = args as { limit?: number; minSeverity?: string };
  const threshold = severityRank(minSeverity.toUpperCase() as Severity);
  const shown = findings.filter(({ severity }) => severityRank(severity) <= threshold).slice(0, limit);
  const of = (severity: Severity): number => findings.filter((finding) => finding.severity === severity).length;
  return {
    counts: { critical: of('CRITICAL'), high: of('HIGH'), medium: of('MEDIUM'), low: of('LOW'), total: findings.length },
    findings: shown.map(describeFinding),
    omitted: findings.length - shown.length,
  };
}

/** Agents start this server in a folder that they do not control, so a relative path would mean something unexpected. */
function targetOf(args: Record<string, unknown>): string {
  const target = args['path'] as string;
  if (!path.isAbsolute(target)) throw new UserError(`"${target}" is a relative path. Pass the absolute path instead.`);
  return target;
}

export const TOOLS: readonly Tool[] = [
  {
    name: 'qrypsol_scan_path',
    title: 'Scan code',
    description:
      'Scans a local folder, .zip archive or file for leaked secrets, unsafe patterns, quantum-vulnerable cryptography and risky crypto dependencies. ' +
      'Returns grades for security hygiene and quantum readiness, and findings with the file, the line and steps to fix each one. Runs offline and changes nothing.',
    inputSchema: { type: 'object', properties: { path: PATH, limit: LIMIT, minSeverity: MIN_SEVERITY }, required: ['path'], additionalProperties: false },
    outputSchema: object({ target: text('Name of the scanned folder or file.'), filesScanned: count, grades: object({ security: GRADE, quantum: GRADE }), counts: COUNTS, findings: list(FINDING), omitted: OMITTED, notes: NOTES }),
    annotations: READ_ONLY,
    run: async (args, { progress }) => {
      const result = await scan(targetOf(args), { allowFile: true, onProgress: (files, file) => progress(files, file) });
      return { target: result.target, filesScanned: result.coverage.filesScanned, grades: result.scores, ...summarize(result.findings, args), notes: coverageNotes(result) };
    },
  },
  {
    name: 'qrypsol_generate_cbom',
    title: 'List cryptography',
    description:
      'Builds a CycloneDX 1.6 cryptography bill of materials (CBOM) for a local folder, .zip archive or file: every algorithm, protocol and crypto package in use, ' +
      'where it occurs, and whether it survives a quantum computer. Runs offline and writes no file.',
    inputSchema: { type: 'object', properties: { path: PATH }, required: ['path'], additionalProperties: false },
    outputSchema: {
      type: 'object',
      description: 'A CycloneDX 1.6 document.',
      properties: { bomFormat: { type: 'string', const: 'CycloneDX' }, specVersion: { type: 'string', const: '1.6' }, serialNumber: { type: 'string' }, metadata: { type: 'object' }, components: list({ type: 'object' }), dependencies: list({ type: 'object' }) },
      required: ['bomFormat', 'specVersion', 'metadata', 'components'],
    },
    annotations: READ_ONLY,
    run: async (args, { progress }) => buildCbom(await scan(targetOf(args), { allowFile: true, onProgress: (files, file) => progress(files, file) })),
  },
  {
    name: 'qrypsol_harden_iac',
    title: 'Check infrastructure files',
    description:
      'Checks Dockerfiles, Docker Compose files, Kubernetes manifests and Terraform in a local folder, .zip archive or file for dangerous settings, such as root containers, ' +
      'open ports and unencrypted storage. Each finding has corrected settings that use the names from the file. Runs offline and changes nothing.',
    inputSchema: { type: 'object', properties: { path: PATH, limit: LIMIT, minSeverity: MIN_SEVERITY }, required: ['path'], additionalProperties: false },
    outputSchema: object({
      target: text('Name of the checked folder or file.'),
      formats: { type: 'object', description: 'How many files of each format were checked.', additionalProperties: count },
      counts: COUNTS,
      findings: list(FINDING),
      omitted: OMITTED,
      notes: NOTES,
    }),
    annotations: READ_ONLY,
    run: async (args, { progress }) => {
      const run = await harden(targetOf(args), (files, file) => progress(files, file));
      const notes = [
        ...(Object.keys(run.formats).length === 0 ? ['No Dockerfiles, Compose files, Kubernetes manifests or Terraform files were found.'] : []),
        ...(run.suppressed > 0 ? [`${run.suppressed} hidden by qrypsol-ignore comments.`] : []),
        ...(run.excluded > 0 ? [`${run.excluded} files or folders excluded by this project's settings.`] : []),
        ...(run.disabledRules.length > 0 ? [`Turned off in .qrypsolrc.json: ${run.disabledRules.join(', ')}.`] : []),
        ...(run.skippedLarge > 0 ? [`Skipped ${run.skippedLarge} files larger than 2 MB.`] : []),
      ];
      return { target: run.target, formats: run.formats, ...summarize(run.findings, args), notes };
    },
  },
  {
    name: 'qrypsol_probe_tls',
    title: 'Check a live server',
    description:
      'Connects to an HTTPS address and checks its TLS version, cipher suite, key exchange (including post-quantum hybrids), certificate and security headers. ' +
      'This is the only QrypSol tool that uses the network. It makes one request to the address you pass and sends no code.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', minLength: 1, description: 'An https:// address, for example https://example.com.' },
        timeoutSeconds: { type: 'integer', minimum: 1, maximum: 60, default: 10, description: 'Gives up after this many seconds.' },
      },
      required: ['url'],
      additionalProperties: false,
    },
    outputSchema: object({
      url: text('The address that was checked.'),
      status: { type: 'integer', description: 'HTTP status.' },
      redirect: { type: ['string', 'null'], description: 'Where the server redirects to. Checks are about the address above, not this one.' },
      tls: object({
        protocol: text('For example TLSv1.3.'),
        cipher: text('Cipher suite.'),
        keyExchange: { type: ['string', 'null'], description: 'Negotiated group, for example X25519MLKEM768. Null for static RSA.' },
        certificate: {
          type: ['object', 'null'],
          properties: { type: { type: 'string' }, bits: { type: 'integer' }, curve: { type: 'string' }, subject: { type: 'string' }, issuer: { type: 'string' }, validTo: { type: 'string' } },
          additionalProperties: false,
        },
        trustError: { type: ['string', 'null'], description: 'Why the certificate is not trusted.' },
      }),
      checks: list(object({ name: text('What was checked.'), value: text('What the server uses.'), result: { type: 'string', enum: ['ok', 'unknown', ...SEVERITIES] }, advice: text('What to change.') }, ['advice'])),
    }),
    annotations: { ...READ_ONLY, openWorldHint: true },
    run: async (args) => {
      const { timeoutSeconds = 10 } = args as { timeoutSeconds?: number };
      const { url, status, redirect, handshake, checks } = await probe(args['url'] as string, timeoutSeconds * 1000);
      const { protocol, cipher, group, certificate, trustError } = handshake;
      return { url, status, redirect, tls: { protocol, cipher, keyExchange: group, certificate, trustError }, checks };
    },
  },
];
