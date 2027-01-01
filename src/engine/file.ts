import { analyzeSource, type AstHit, extractScripts } from './ast.js';
import { auditDependencies, type ManifestReport } from './deps/audit.js';
import { fileKind } from './filetype.js';
import { isPolicyRule, type Policy } from './policy/policy.js';
import { ruleMeta } from './rules/catalog.js';
import { scanPqc } from './rules/pqc.js';
import { redact, scanLinePatterns, scanSecrets, type Span } from './rules/secrets.js';
import { dedupe, findingId, fingerprint, score } from './scorer.js';
import { readSuppressions } from './suppress.js';
import { stripControl } from './text.js';
import type { CryptoAsset, CryptoLibrary, Finding, RawFinding, ScanResult, Score, Severity, Snippet, SourceFile } from './types.js';

// Everything in this module works on text in memory, so it also runs in a browser.

const CONTEXT_LINES = 2;
const MAX_LINE_LENGTH = 200;

export interface FileReport {
  findings: Finding[];
  /** Every algorithm in the file. Suppressions hide findings, not the inventory. */
  assets: CryptoAsset[];
  /** Cryptographic packages, when the file is a dependency manifest. */
  libraries: CryptoLibrary[];
  parseFailed: boolean;
  /** Findings hidden by qrypsol-ignore comments. */
  suppressed: number;
}

const NO_RULES: ReadonlySet<string> = new Set();

export interface FileOptions {
  /** Turn this off when the manifests of a project are audited together. See `finishManifest`. */
  dependencies?: boolean;
  /** Rules from a file, which run next to the built-in ones. */
  policy?: Policy | undefined;
}

/** Runs every rule module on one file. */
export function scanFile(file: SourceFile, disabledRules: ReadonlySet<string> = NO_RULES, { dependencies = true, policy }: FileOptions = {}): FileReport {
  const kind = fileKind(file.path, file.content);
  let ast: AstHit[] | null = null;
  let parseFailed = false;
  if (kind === 'js' || kind === 'markup') {
    const code = kind === 'markup' ? extractScripts(file.content) : file.content;
    const result = analyzeSource(code, kind === 'markup' ? `${file.path}.tsx` : file.path);
    if (result.parsed) ast = result.hits;
    else parseFailed = true;
  }

  const secrets = scanSecrets(file, kind);
  const pqc = scanPqc(file, kind, ast);
  const web: RawFinding[] = ast
    ? ast.flatMap((hit) => (hit.kind === 'web' ? [{ ruleId: hit.pattern, file: file.path, line: hit.line }] : []))
    : scanLinePatterns(file, kind);

  const [manifest] = dependencies ? auditDependencies([file]) : [];
  const custom = policy?.check(file, kind, disabledRules);
  const { findings, suppressed } = finish(file, [...secrets.findings, ...web, ...pqc.findings, ...(manifest?.findings ?? []), ...(custom?.findings ?? [])], [...secrets.redactions, ...(custom?.redactions ?? [])], disabledRules);
  return { findings, assets: [...pqc.assets, ...(manifest?.assets ?? [])], libraries: manifest?.libraries ?? [], parseFailed, suppressed };
}

/** Turns the audit of one manifest into findings. Snippets are redacted, because registry addresses can hold passwords. */
export function finishManifest({ file, findings }: ManifestReport, disabledRules: ReadonlySet<string> = NO_RULES): { findings: Finding[]; suppressed: number } {
  if (findings.length === 0) return { findings: [], suppressed: 0 };
  return finish(file, findings, scanSecrets(file, fileKind(file.path, file.content)).redactions, disabledRules);
}

/** Applies suppressions, then attaches the catalog text and a redacted snippet to each finding. */
export function finish(
  file: SourceFile,
  found: readonly RawFinding[],
  redactions: readonly Span[],
  disabledRules: ReadonlySet<string>,
): { findings: Finding[]; suppressed: number } {
  const enabled = dedupe(
    found.filter((finding) => !disabledRules.has(finding.ruleId)),
    (id) => ruleMeta(id).severity,
  );
  if (enabled.length === 0) return { findings: [], suppressed: 0 };
  const isSuppressed = readSuppressions(file.content);
  const raw = enabled.filter((finding) => !isSuppressed(finding.ruleId, finding.line));
  // Snippets come from the redacted text, so no report ever contains a detected secret.
  const lines = redact(file.content, redactions).split(/\r?\n/);
  return { findings: raw.map((finding) => toFinding(finding, lines)), suppressed: enabled.length - raw.length };
}

function toFinding(finding: RawFinding & { severity: Severity }, lines: readonly string[]): Finding {
  const meta = finding.meta ?? ruleMeta(finding.ruleId);
  const replacement = finding.text?.replacement ?? meta.replacement;
  return {
    id: findingId(finding),
    fingerprint: fingerprint(finding, lines[finding.line - 1] ?? ''),
    ruleId: finding.ruleId,
    title: meta.title,
    category: meta.category,
    severity: finding.severity,
    file: finding.file,
    line: finding.line,
    ...(finding.subject ? { subject: finding.subject } : {}),
    why: finding.text?.why ?? meta.why,
    fix: finding.text?.fix ?? meta.fix,
    ...(replacement ? { replacement } : {}),
    ...(meta.cwe ? { cwe: meta.cwe } : {}),
    ...(finding.example ? { example: finding.example } : {}),
    snippet: snippetAt(lines, finding.line),
  };
}

function snippetAt(lines: readonly string[], line: number): Snippet {
  const start = Math.max(1, line - CONTEXT_LINES);
  const end = Math.min(lines.length, line + CONTEXT_LINES);
  return {
    startLine: start,
    highlight: line,
    lines: lines.slice(start - 1, end).map((text) => {
      const clean = stripControl(text).replace(/\t/g, '  ');
      return clean.length > MAX_LINE_LENGTH ? `${clean.slice(0, MAX_LINE_LENGTH)}…` : clean;
    }),
  };
}

/** Rules from a file do not count here, so that a grade means the same in every project. */
export const scoresFor = (findings: readonly Finding[]): ScanResult['scores'] => {
  const of = (category: Finding['category']): Score => score(findings.filter((finding) => finding.category === category && !isPolicyRule(finding.ruleId)));
  return { security: of('security'), quantum: of('quantum') };
};
