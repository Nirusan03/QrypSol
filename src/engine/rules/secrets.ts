import type { WebPattern } from '../ast.js';
import { type FileKind, isLockfile } from '../filetype.js';
import { sha256 } from '../hash.js';
import { decodeBase64Url, LineIndex, maskHashComments, maskPython, shannonEntropy } from '../text.js';
import type { RawFinding, Severity, SourceFile } from '../types.js';
import type { RuleId } from './catalog.js';

export interface Span {
  start: number;
  end: number;
  /** Leading characters that stay visible, so the reader can recognise the token type. */
  keep: number;
}

interface TokenRule {
  id: RuleId;
  /** Cheap substring check that skips the regex for most files. */
  hint: RegExp;
  pattern: RegExp;
  keep: number;
  accept?: (value: string) => boolean;
}

const TOKEN_RULES: TokenRule[] = [
  { id: 'secret/anthropic-key', hint: /sk-ant-/, pattern: /\bsk-ant-[a-z]{3,6}\d{2}-[\w-]{20,}/g, keep: 12 },
  {
    id: 'secret/openai-key',
    hint: /sk-/,
    pattern: /\bsk-(?!ant-)(?:(?:proj|svcacct|admin)-[\w-]{20,}|[A-Za-z0-9]{32,})/g,
    keep: 8,
  },
  { id: 'secret/aws-access-key-id', hint: /AKIA|ASIA/, pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, keep: 4 },
  {
    id: 'secret/aws-secret-key',
    hint: /aws/i,
    pattern: /(?<=aws.{0,24}(?:secret|private).{0,24}[:=]\s{0,4}["'`]?)(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/gi,
    keep: 0,
  },
  { id: 'secret/stripe-live-key', hint: /k_live_/, pattern: /\b[sr]k_live_[A-Za-z0-9]{16,}/g, keep: 8 },
  { id: 'secret/stripe-test-key', hint: /k_test_/, pattern: /\b[sr]k_test_[A-Za-z0-9]{16,}/g, keep: 8 },
  { id: 'secret/github-token', hint: /gh[pousr]_|github_pat_/, pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{22,})/g, keep: 4 },
  { id: 'secret/supabase-service-role', hint: /sb_secret_/, pattern: /\bsb_secret_[\w-]{20,}/g, keep: 10 },
  {
    id: 'secret/supabase-service-role',
    hint: /eyJ/,
    pattern: /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/g,
    keep: 3,
    accept: (value) => jwtRole(value) === 'service_role',
  },
  { id: 'secret/slack-token', hint: /xox[abeoprs]-|xapp-/, pattern: /\b(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{20,}/g, keep: 5 },
  {
    id: 'secret/slack-webhook',
    hint: /hooks\.slack\.com/,
    pattern: /https:\/\/hooks\.slack\.com\/(?:services|workflows)\/[\w/-]{20,}/g,
    keep: 24,
  },
];

/**
 * Requires key material after the header, so code that only looks for the header is not reported.
 * The body stops at the next `-----`, which keeps the search linear on files full of headers.
 */
const PRIVATE_KEY =
  /-----BEGIN (?:(RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----(?=(?:[\s"'`+,]|\\[nr])*(?:[A-Za-z0-9+/=]{16}|Proc-Type:))[^-]*(?:-(?!----)[^-]*)*(?:-----END [A-Z ]{0,20}PRIVATE KEY-----|$(?![\s\S]))/g;

const CREDENTIAL_NAME = 'secret|token|passw(?:or)?d|passphrase|api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|signing[_-]?key|credential';
const QUOTED_ASSIGNMENT = new RegExp(
  `(?:${CREDENTIAL_NAME})[\\w.-]{0,30}["'\`]?\\]?\\s{0,40}(?::?\\s{0,4}(?:string|&(?:'static )?str)\\s{0,4})?(?:=>|:=|[:=])\\s{0,40}(["'\`])([^"'\`\\n]{6,4096})\\1`,
  'gi',
);
const BARE_ASSIGNMENT = new RegExp(
  `(?:^|[ \\t])[\\w.-]{0,60}(?:${CREDENTIAL_NAME})[\\w.-]{0,30}[ \\t]{0,40}[:=][ \\t]{0,40}([^\\s"'\`#,;]{6,4096})`,
  'gim',
);
const URL_PASSWORD = /:\/\/[^\s:/@"'`]{1,64}:([^\s@/"'`]{4,128})@/g;

const PLACEHOLDER =
  /x{4,}|\*{3,}|\.{3}|<[^>]*>|your[_-]?|change[_-]?me|replace[_-]?(me|this|with)|example|placeholder|redacted|dummy|insert[_-]|todo|(.)\2{7,}/i;
const REFERENCE = /^(?:https?:|\/|\.{1,2}\/|\$|%|\{\{|@|process\.|import\.|os\.|env\.|vault:|arn:|secretKeyRef|file:)|[$#]\{|\{\{/;
/** Base64 can start with a slash, and password hashes start with a dollar sign. */
const AMBIGUOUS_REFERENCE = /^(?:\/|\$(?!\w+$|[{(]))/;

function jwtPayload(token: string): Record<string, unknown> {
  try {
    const payload: unknown = JSON.parse(decodeBase64Url(token.split('.')[1] ?? ''));
    return typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
const jwtRole = (token: string): string => String(jwtPayload(token)['role']);

/** A token that nobody accepts any more. */
function hasExpired(value: string): boolean {
  if (!value.startsWith('eyJ')) return false;
  const expiry = jwtPayload(value)['exp'];
  return typeof expiry === 'number' && expiry * 1000 < Date.now();
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz';
/** Six letters in the order of the alphabet, or abc123. By chance, that happens in fewer than one of 100,000 keys. */
const followsAlphabet = (value: string): boolean =>
  /abc[_-]?123/i.test(value) || Array.from({ length: ALPHABET.length - 5 }, (_, at) => ALPHABET.slice(at, at + 6)).some((run) => value.toLowerCase().includes(run));

/** Values that only stand for a secret: FORBIDDEN_VALUE2, or `username:password` in Base64. */
const standsForSecret = (value: string): boolean =>
  /^[A-Z]{3,}(?:_[A-Z]{3,})*_[A-Z]{3,}\d{0,2}$/.test(value) || (value.length % 4 === 0 && /^[A-Za-z0-9+/]{16,64}={0,2}$/.test(value) && /^user(?:name)?:pass(?:word)?$/i.test(decodeBase64Url(value)));

/** Random-looking: long enough, mixes letters and digits, and has high entropy. */
export function looksRandom(value: string): boolean {
  // Identifiers such as cache.ephemeral_1h_input_tokens are varied enough to pass the entropy test.
  const parts = value.split(/[._\-:/]+/);
  if (parts.length >= 3 && parts.every((part) => /^(?:[A-Z]?[a-z]*|[A-Z]+|\d{1,4}[a-z]?)$/.test(part))) return false;
  return (
    value.length >= 16 &&
    /[A-Za-z]/.test(value) &&
    /\d/.test(value) &&
    !/\.(?:js|ts|json|pem|key|crt|txt|ya?ml|py|com|net|org|io)$/i.test(value) &&
    shannonEntropy(value) >= 3.5
  );
}

/** True for keys that are recognised by their own format, under any name. */
export const hasKnownFormat = (value: string): boolean => value.length >= 16 && scanSecrets({ path: 'value', content: value }, 'text').findings.length > 0;

export interface SecretScan {
  findings: RawFinding[];
  /** Where the value of each finding is. */
  matches: { ruleId: RuleId; start: number; end: number }[];
  /** Everything that must be masked before a snippet leaves this module. */
  redactions: Span[];
}

export function scanSecrets(file: SourceFile, kind: FileKind): SecretScan {
  const { content } = file;
  const lines = new LineIndex(content);
  const findings: RawFinding[] = [];
  const matches: SecretScan['matches'] = [];
  const redactions: Span[] = [];
  // One flag per character: comparing spans pairwise is far too slow for files full of assignments.
  const masked = new Uint8Array(content.length);
  const overlaps = (start: number, end: number): boolean => masked.subarray(start, end).includes(1);
  const mask = (start: number, end: number, keep: number): void => {
    redactions.push({ start, end, keep });
    masked.fill(1, start, end);
  };
  /** `token` is an issued key. Passwords are left out, because the hash of a weak one could be guessed. */
  const report = (ruleId: RuleId, offset: number, end: number, { severity, subject, token }: { severity?: Severity | undefined; subject?: string; token?: string } = {}): void => {
    const finding: RawFinding = { ruleId, file: file.path, line: lines.lineAt(offset), ...(token ? { mark: sha256(token).slice(0, 16) } : {}) };
    if (severity) finding.severity = severity;
    if (subject) finding.subject = subject;
    findings.push(finding);
    matches.push({ ruleId, start: offset, end });
  };

  if (content.includes('PRIVATE KEY-----')) {
    for (const match of content.matchAll(PRIVATE_KEY)) {
      const label = match[1];
      const encrypted = label === 'ENCRYPTED' || match[0].includes('Proc-Type: 4,ENCRYPTED');
      report('secret/private-key', match.index, match.index + match[0].length, { severity: encrypted ? 'HIGH' : undefined, subject: `${label ? `${label} ` : ''}PRIVATE KEY`, token: match[0] });
      mask(match.index, match.index + match[0].length, match[0].indexOf('KEY-----') + 8);
    }
  }

  for (const rule of TOKEN_RULES) {
    if (!rule.hint.test(content)) continue;
    for (const match of content.matchAll(rule.pattern)) {
      const value = match[0];
      if (PLACEHOLDER.test(value) || (rule.accept && !rule.accept(value))) continue;
      const end = match.index + value.length;
      if (overlaps(match.index, end)) continue;
      report(rule.id, match.index, end, { token: value });
      mask(match.index, end, rule.keep);
    }
  }

  if (!isLockfile(file.path)) {
    const consider = (match: RegExpExecArray, value: string, quoted: boolean): void => {
      const start = match.index + match[0].lastIndexOf(value);
      const end = start + value.length;
      const reference = REFERENCE.test(value);
      const code = /[()]/.test(value);
      if (reference && !(AMBIGUOUS_REFERENCE.test(value) && looksRandom(value))) return;
      if ((code && !quoted) || PLACEHOLDER.test(value) || overlaps(start, end)) return;
      // Mask anything assigned to a credential name, even when it is too weak a signal to report.
      mask(start, end, 0);
      // The start of the variable name, on the same line. Minified files can have lines of a megabyte.
      const name = content.slice(Math.max(0, match.index - 80), start).split('\n').at(-1) ?? '';
      const publicByDesign = /public|publishable|anon/i.test(name) || jwtRole(value) === 'anon';
      if (publicByDesign || reference || code || /\s/.test(value) || !looksRandom(value)) return;
      if (!hasExpired(value) && !followsAlphabet(value) && !standsForSecret(value)) report('secret/generic', start, end);
    };
    for (const match of content.matchAll(QUOTED_ASSIGNMENT)) consider(match, match[2] as string, true);
    if (kind === 'config' || kind === 'docker' || kind === 'shell' || kind === 'nginx') {
      for (const match of content.matchAll(BARE_ASSIGNMENT)) consider(match, match[1] as string, false);
    }
  }
  for (const match of content.matchAll(URL_PASSWORD)) {
    const value = match[1] as string;
    const start = match.index + match[0].length - 1 - value.length;
    if (!overlaps(start, start + value.length)) mask(start, start + value.length, 0);
  }

  return { findings, matches, redactions };
}

/** Masks every span. Line breaks inside a span are kept, so line numbers do not move. */
export function redact(content: string, spans: readonly Span[]): string {
  let out = '';
  let cursor = 0;
  for (const span of [...spans].sort((a, b) => a.start - b.start)) {
    if (span.end <= cursor) continue;
    // A span that starts inside the previous one only extends it.
    const overlaps = span.start < cursor;
    const visible = overlaps ? cursor : Math.min(span.start + span.keep, span.end);
    const breaks = content.slice(visible, span.end).replace(/[^\n]/g, '');
    out += overlaps ? breaks : `${content.slice(cursor, visible)}[REDACTED]${breaks}`;
    cursor = span.end;
  }
  return out + content.slice(cursor);
}

/** Calls whose `verify` argument is about TLS. In others, such as jwt.decode, it means something else. */
const HTTP_CALL = /(?:^|\.)(?:get|post|put|patch|delete|head|options|request|stream|send|Session|Client|AsyncClient|HTTPTransport|client|resource)$/;

/** Whether the argument at `index` belongs to an HTTP call. */
function inHttpCall(text: string, index: number): boolean {
  let depth = 0;
  for (let i = index - 1; i >= Math.max(0, index - 500); i--) {
    if (text[i] === ')') depth++;
    if (text[i] === '(' && depth-- === 0) return HTTP_CALL.test(/[\w.]*$/.exec(text.slice(Math.max(0, i - 80), i))?.[0] ?? '');
  }
  return false;
}

/** Dangerous patterns outside of JS/TS, plus a fallback for JS/TS that did not parse. */
const LINE_PATTERNS: { id: WebPattern; kinds: readonly FileKind[]; pattern: RegExp; applies?: (text: string, index: number) => boolean }[] = [
  { id: 'web/eval', kinds: ['python', 'js', 'markup'], pattern: /(?<![\w.$]|\bdef\s{1,9})eval\s*\(/g },
  { id: 'web/dangerous-html', kinds: ['js', 'markup'], pattern: /\bdangerouslySetInnerHTML\s*[=:]/g },
  { id: 'web/command-injection', kinds: ['js', 'markup'], pattern: /(?<![\w$])(?:child_process\.)?exec(?:Sync)?\s*\(\s*`[^`\n]*\$\{/g },
  { id: 'web/cors-wildcard', kinds: ['js', 'markup'], pattern: /\borigin\s*:\s*(?:\[\s*)?(["'`])\*\1/g },
  {
    id: 'web/cors-wildcard',
    kinds: ['python'],
    pattern: /\b(?:allow_origins|origins|CORS_ORIGINS|CORS_ALLOWED_ORIGINS|resources)\s*=\s*(?:\[\s*)?(["'])\*\1|\bCORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True/g,
  },
  {
    id: 'web/cors-wildcard',
    kinds: ['python', 'nginx', 'config', 'js', 'markup'],
    // `< Access-Control-Allow-Origin: *` is a response that was copied from the output of curl.
    pattern: /(?<!<\s?)Access-Control-Allow-Origin["']?\]?\s*(?:[,:=]\s*)?["']?\*/gi,
  },
  { id: 'web/tls-verify-disabled', kinds: ['js', 'markup'], pattern: /\brejectUnauthorized["']?\s*:\s*false\b/g },
  {
    id: 'web/tls-verify-disabled',
    kinds: ['js', 'markup', 'config', 'shell', 'docker'],
    pattern: /\bNODE_TLS_REJECT_UNAUTHORIZED(?:["']?\])?[ \t]*[ =:][ \t]*["']?0(?![\w.])/g,
  },
  { id: 'web/tls-verify-disabled', kinds: ['python'], pattern: /(?<![\w.])verify\s*=\s*False\b/g, applies: inHttpCall },
  {
    id: 'web/tls-verify-disabled',
    kinds: ['python'],
    pattern: /\.verify\s*=\s*False\b|\bverify_ssl\s*=\s*False\b|\b(?:verify_mode|cert_reqs)\s*=\s*(?:ssl\.|["'])?CERT_NONE\b|\bssl\._create_unverified_context\b/g,
  },
];

export function scanLinePatterns(file: SourceFile, kind: FileKind): RawFinding[] {
  const applicable = LINE_PATTERNS.filter((rule) => rule.kinds.includes(kind));
  if (applicable.length === 0) return [];
  const text = kind === 'python' ? maskPython(file.content) : kind === 'js' || kind === 'markup' ? file.content : maskHashComments(file.content);
  const lines = new LineIndex(text);
  return applicable.flatMap((rule) =>
    [...text.matchAll(rule.pattern)]
      .filter((match) => rule.applies?.(text, match.index) ?? true)
      .map((match) => ({ ruleId: rule.id, file: file.path, line: lines.lineAt(match.index) })),
  );
}
