import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { auditCerts, daysLeft, labelOf } from '../certs/audit.js';
import { DEFAULT_COMMITS } from '../commands/defaults.js';
import { auditAgents } from '../engine/agent/index.js';
import { UserError } from '../engine/errors.js';
import { harden } from '../engine/iac/index.js';
import { scan } from '../engine/index.js';
import { probe } from '../engine/probe.js';
import { severityRank } from '../engine/scorer.js';
import { stripControl } from '../engine/text.js';
import { type Finding, SEVERITIES, type Severity } from '../engine/types.js';
import { scanHistory } from '../history/scan.js';
import { agentNotes } from '../reporters/agents.js';
import { buildCbom } from '../reporters/cbom.js';
import { certNotes } from '../reporters/certs.js';
import { historyNotes } from '../reporters/history.js';
import { coverageNotes } from '../reporters/notes.js';
import { applyFixes } from '../fixer/apply.js';
import { planFixes } from '../fixer/plan.js';
import type { Fix } from '../fixer/types.js';
import { noteOf, type Preview, previewOf } from '../reporters/fix.js';
import type { Tool, ToolContext } from './server.js';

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

const FOLDER = { type: 'string', minLength: 1, description: 'Absolute path of a Git repository, or of a folder inside of one, on this machine.' } as const;
/** Notes are written for a terminal, and can name files. */
const plain = (notes: readonly string[]): string[] => notes.map((note) => stripControl(stripVTControlCharacters(note)));
const severityCounts = (findings: readonly { severity: Severity }[]): object => {
  const of = (severity: Severity): number => findings.filter((finding) => finding.severity === severity).length;
  return { critical: of('CRITICAL'), high: of('HIGH'), medium: of('MEDIUM'), low: of('LOW'), total: findings.length };
};
/** The worst findings, as many as were asked for. They arrive in order. */
function pick<T extends { severity: Severity }>(findings: readonly T[], args: Record<string, unknown>): T[] {
  const { limit = LIMIT.default, minSeverity = MIN_SEVERITY.default } = args as { limit?: number; minSeverity?: string };
  const threshold = severityRank(minSeverity.toUpperCase() as Severity);
  return findings.filter(({ severity }) => severityRank(severity) <= threshold).slice(0, limit);
}

const GRADES = object({ security: GRADE, quantum: GRADE });
const FIX_PATH = { type: 'string', minLength: 1, description: 'Absolute path of a project folder or a single file on this machine.' } as const;
const FIX = object({
  file: text('Path relative to the project.'),
  line: { type: 'integer', minimum: 1 },
  ruleId: text('Rule whose finding this fixes.'),
  title: text('What changes.'),
  note: text('What to check, and what can stop working.'),
});
const FIX_GROUP = object({
  fixes: list(FIX),
  diff: text('Unified diff. Detected secrets are redacted, so it is for reading and not for `git apply`.'),
  omittedDiffs: { ...count, description: 'Files whose diff was left out, because the result would be too long.' },
});
const LEFT_ALONE = { ...list(object({ file: text('Path relative to the project.'), reason: text('Why no fix is used here.') })), description: 'Files that could be fixed, but were left as they are.' };
const MAX_DIFF_LENGTH = 100_000;

const describeFix = ({ file, fix }: { file: string; fix: Fix }): object => ({ file: stripControl(file), line: fix.line, ruleId: fix.ruleId, title: stripControl(fix.title), note: noteOf(fix) });

/** Whole files only, so that every diff in the answer is complete. */
function limitDiffs(diffs: readonly string[]): { diff: string; omittedDiffs: number } {
  let length = 0;
  const shown = diffs.filter((diff) => (length += diff.length) <= MAX_DIFF_LENGTH);
  return { diff: stripVTControlCharacters(shown.join('\n')), omittedDiffs: diffs.length - shown.length };
}

/** Progress for loops that only name the file. */
function counter(progress: ToolContext['progress']): (file: string) => void {
  let files = 0;
  return (file) => progress(++files, file);
}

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
  const shown = pick(findings, args);
  return {
    counts: severityCounts(findings),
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
    name: 'qrypsol_agent_audit',
    title: 'Check AI agents and MCP servers',
    description:
      'Checks the AI agents, tools and MCP servers in a local folder, .zip archive or file, in JavaScript, TypeScript, Python and settings files. Finds tools that run shell commands, SQL or file writes ' +
      'with unchecked input, model output that is executed, prompt injection, keys in agent settings and servers that are open to the network. Runs offline and changes nothing.',
    inputSchema: { type: 'object', properties: { path: PATH, limit: LIMIT, minSeverity: MIN_SEVERITY }, required: ['path'], additionalProperties: false },
    outputSchema: object({
      target: text('Name of the checked folder or file.'),
      agentFiles: { ...count, description: 'Files with agents, tools or MCP servers in them. The others were not checked.' },
      counts: COUNTS,
      findings: list(FINDING),
      omitted: OMITTED,
      notes: NOTES,
    }),
    annotations: READ_ONLY,
    run: async (args, { progress }) => {
      const run = await auditAgents(targetOf(args), (files, file) => progress(files, file));
      return { target: run.target, agentFiles: Object.values(run.files).flat().length, ...summarize(run.findings, args), notes: plain(agentNotes(run)) };
    },
  },
  {
    name: 'qrypsol_audit_certs',
    title: 'Check certificates and keys',
    description:
      'Reads the certificates and keys in a local folder, .zip archive or file (.pem, .crt, .cer, .der, .pub and .key) and lists their algorithm, size and end date. Finds keys that a quantum computer will break, ' +
      'weak keys, old signatures such as SHA-1, and certificates that have expired or will soon. Private keys are only named, and never returned. Runs offline and changes nothing.',
    inputSchema: { type: 'object', properties: { path: PATH, limit: LIMIT, minSeverity: MIN_SEVERITY }, required: ['path'], additionalProperties: false },
    outputSchema: object({
      target: text('Name of the checked folder or file.'),
      items: list(
        object(
          {
            file: text('Path relative to the checked folder.'),
            line: { type: 'integer', minimum: 1 },
            kind: { type: 'string', enum: ['certificate', 'public-key', 'private-key'] },
            label: text('For example "RSA-2048 certificate of example.com".'),
            algorithm: text('Missing when the key has a password or is of an unknown kind.'),
            encrypted: { type: 'boolean', description: 'Whether a private key has a password.' },
            expires: text('Last day of a certificate, as an ISO date.'),
            daysLeft: { type: 'integer', description: 'Negative when the certificate has expired.' },
          },
          ['algorithm', 'encrypted', 'expires', 'daysLeft'],
        ),
      ),
      omittedItems: { ...count, description: 'Certificates and keys left out because of limit.' },
      counts: COUNTS,
      findings: list(FINDING),
      omitted: OMITTED,
      notes: NOTES,
    }),
    annotations: READ_ONLY,
    run: async (args, { progress }) => {
      const now = new Date();
      const run = await auditCerts(targetOf(args), { now, onProgress: (files, file) => progress(files, file) });
      const { limit = LIMIT.default } = args as { limit?: number };
      const items = run.items.slice(0, limit).map((item) => ({
        file: stripControl(item.file),
        line: item.line,
        kind: item.kind,
        label: stripControl(labelOf(item)),
        ...(item.key ? { algorithm: item.key.name } : {}),
        ...(item.encrypted === undefined ? {} : { encrypted: item.encrypted }),
        ...(item.certificate ? { expires: item.certificate.notAfter.toISOString(), daysLeft: daysLeft(item.certificate.notAfter, now) } : {}),
      }));
      return { target: run.target, items, omittedItems: run.items.length - items.length, ...summarize(run.findings, args), notes: plain(certNotes(run)) };
    },
  },
  {
    name: 'qrypsol_scan_history',
    title: 'Find secrets in the Git history',
    description:
      'Reads old commits of a local Git repository and finds secrets that were committed at some time, also when they were deleted later. Says for each one which commit added it, when, and whether the newest commit still has it. ' +
      'A deleted secret is still in every clone, so it has to be replaced. Secrets are redacted. Runs offline and changes nothing.',
    inputSchema: {
      type: 'object',
      properties: {
        path: FOLDER,
        maxCommits: { type: 'integer', minimum: 1, maximum: 100_000, default: DEFAULT_COMMITS, description: 'Reads this many commits, the newest first.' },
        since: { type: 'string', minLength: 1, description: 'Only commits after this date, for example 2026-01-01.' },
        allBranches: { type: 'boolean', default: false, description: 'Reads every branch and tag, and not only the current branch.' },
        limit: LIMIT,
        minSeverity: MIN_SEVERITY,
      },
      required: ['path'],
      additionalProperties: false,
    },
    outputSchema: object({
      target: text('Name of the repository or folder.'),
      commitsRead: count,
      counts: COUNTS,
      findings: list(
        object(
          {
            ruleId: text('Rule that matched.'),
            severity: { type: 'string', enum: SEVERITIES },
            title: text('What was found.'),
            subject: text('What kind of key it is.'),
            commit: text('Short ID of the commit that added it first.'),
            date: text('When it was committed, as an ISO date.'),
            author: text('Name of the author of the commit.'),
            file: text('File in that commit.'),
            line: { type: 'integer', minimum: 1 },
            code: text('The line in question. The secret is redacted.'),
            status: { type: 'string', enum: ['current', 'deleted'], description: '`current`: the newest commit still has it. `deleted`: it is gone from the files, but not from the history.' },
            currentFiles: { ...list({ type: 'string' }), description: 'Files that have it in the newest commit.' },
          },
          ['subject'],
        ),
      ),
      omitted: OMITTED,
      notes: NOTES,
    }),
    annotations: READ_ONLY,
    run: async (args, { progress }) => {
      const { maxCommits = DEFAULT_COMMITS, since, allBranches = false } = args as { maxCommits?: number; since?: string; allBranches?: boolean };
      const run = await scanHistory(targetOf(args), { maxCommits, allBranches, ...(since === undefined ? {} : { since }), onProgress: (commits, file) => progress(commits, file) });
      const shown = pick(run.findings, args);
      return {
        target: run.target,
        commitsRead: run.commits,
        counts: severityCounts(run.findings),
        findings: shown.map(({ ruleId, severity, title, subject, commit, file, line, code, status, currentFiles }) => ({
          ruleId,
          severity,
          title,
          ...(subject ? { subject } : {}),
          commit: commit.short,
          date: commit.date,
          author: stripControl(commit.author),
          file: stripControl(file),
          line,
          code: stripControl(code),
          status,
          currentFiles: currentFiles.map((name) => stripControl(name)),
        })),
        omitted: run.findings.length - shown.length,
        notes: plain(historyNotes(run)),
      };
    },
  },
  {
    name: 'qrypsol_preview_fixes',
    title: 'Preview automatic fixes',
    description:
      'Shows what `qrypsol fix` would change in a local folder or file, as unified diffs. The fixes are fixed rules, not generated text: old hashes and TLS versions, ' +
      'open CORS, root containers, missing Nginx headers and secrets in code. `safe` fixes can be applied as they are, `review` fixes need a decision by the user. Runs offline and changes nothing.',
    inputSchema: { type: 'object', properties: { path: FIX_PATH }, required: ['path'], additionalProperties: false },
    outputSchema: object({ safe: FIX_GROUP, review: { ...FIX_GROUP, description: 'Comes on top of the safe fixes.' }, leftAlone: LEFT_ALONE, apply: text('Command that applies the safe fixes. Add --include-review for all of them.') }),
    annotations: READ_ONLY,
    run: async (args, { progress }) => {
      const { root, plan, problems } = await planFixes(targetOf(args), counter(progress));
      const preview = previewOf(plan);
      const group = ({ fixes, diffs }: Preview['safe']): object => ({ fixes: fixes.map(describeFix), ...limitDiffs(diffs) });
      return { safe: group(preview.safe), review: group(preview.review), leftAlone: [...problems, ...preview.problems].map(({ path: file, reason }) => ({ file, reason })), apply: `qrypsol fix ${JSON.stringify(root)} --apply` };
    },
  },
  {
    name: 'qrypsol_apply_fixes',
    title: 'Apply automatic fixes',
    description:
      'Changes files: applies the safe fixes from qrypsol_preview_fixes to a local folder or file, and with includeReview also the ones that need a review. ' +
      'Show the preview to the user first. The original files are saved in .qrypsol-backup, every patched script is parsed before it is written, and the result has the grades before and after. Runs offline.',
    inputSchema: {
      type: 'object',
      properties: { path: FIX_PATH, includeReview: { type: 'boolean', default: false, description: 'Also applies the fixes that need a review. Only set this when the user has seen them and agreed.' } },
      required: ['path'],
      additionalProperties: false,
    },
    outputSchema: object({
      applied: list(FIX),
      leftAlone: LEFT_ALONE,
      waitingForReview: { ...count, description: 'Fixes that were not applied, because they need a review.' },
      grades: { type: ['object', 'null'], properties: { before: GRADES, after: GRADES }, required: ['before', 'after'], additionalProperties: false, description: 'Null when no file was changed.' },
      findings: object({ before: count, after: count }),
      backup: { type: ['string', 'null'], description: 'Folder with the original files, relative to the project.' },
      undo: { type: ['string', 'null'], description: 'Command that restores the original files.' },
    }),
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    run: async (args, { progress }) => {
      const workspace = await planFixes(targetOf(args), counter(progress));
      const { patches, problems, waiting, change } = await applyFixes(workspace, ({ tier }) => tier === 'safe' || args['includeReview'] === true);
      return {
        applied: patches.flatMap(({ path: file, fixes }) => fixes.map((fix) => describeFix({ file, fix }))),
        leftAlone: problems.map(({ path: file, reason }) => ({ file, reason })),
        waitingForReview: waiting,
        grades: change ? { before: change.before.scores, after: change.after.scores } : null,
        findings: { before: change?.before.findings.length ?? 0, after: change?.after.findings.length ?? 0 },
        backup: change?.backup ?? null,
        undo: change ? `qrypsol fix ${JSON.stringify(workspace.root)} --rollback` : null,
      };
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
