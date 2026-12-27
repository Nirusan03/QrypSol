import { ALGORITHMS, classifyCipher, classifyHash, classifyJwa, classifyKeyType, type CryptoMatch, ec, type TlsVersion } from '../algorithms.js';
import type { LineIndex } from '../text.js';
import type { AlgorithmId, CryptoAsset, CryptoUsage, RawFinding, RuleOutput, Severity } from '../types.js';
import type { RuleId } from './catalog.js';

/** Collects findings and CBOM assets for one file. */
export class Collector implements RuleOutput {
  readonly findings: RawFinding[] = [];
  readonly assets: CryptoAsset[] = [];

  constructor(private readonly file: string) {}

  asset(match: CryptoMatch, usage: CryptoUsage, line: number): void {
    const asset: CryptoAsset = { name: match.name, algorithm: match.algorithm, usage, file: this.file, line };
    if (match.parameter !== undefined) asset.parameter = match.parameter;
    this.assets.push(asset);
  }

  finding(ruleId: RuleId, line: number, subject: string, severity?: Severity): void {
    this.findings.push({ ruleId, file: this.file, line, subject, ...(severity ? { severity } : {}) });
  }

  /** Records a use of an algorithm, and a finding when that algorithm needs replacing. */
  crypto(match: CryptoMatch, usage: CryptoUsage, line: number, options: { jwt?: boolean; severity?: Severity } = {}): void {
    this.asset(match, usage, line);
    if (ALGORITHMS[match.algorithm].status === 'quantum-safe') return;
    const ruleId = options.jwt && usage === 'sign' ? 'pqc/jwt-classical' : ruleFor(match.algorithm, usage);
    this.finding(ruleId, line, match.name, options.severity ?? severityFor(match, usage));
  }

  tls(version: TlsVersion, bound: 'min' | 'only' | 'with-1.3', line: number): void {
    const algorithm: AlgorithmId = version === 'TLS 1.3' ? 'TLS-1.3' : version === 'TLS 1.2' ? 'TLS-1.2' : 'TLS-LEGACY';
    this.asset({ algorithm, name: version }, 'protocol', line);
    if (version === 'TLS 1.3') return;
    if (version === 'TLS 1.2') {
      // TLS 1.2 next to 1.3 is common practice. Without 1.3, post-quantum key exchange is impossible.
      this.finding('pqc/tls-1.2', line, version, bound === 'only' ? 'MEDIUM' : 'LOW');
      return;
    }
    this.finding(ruleForAsset({ algorithm, name: version, usage: 'protocol' }) as RuleId, line, version);
  }

  /** Protocol versions that are enabled together. */
  tlsList(versions: readonly (TlsVersion | null)[], line: number): void {
    const known = new Set(versions.filter((version) => version !== null));
    for (const version of known) this.tls(version, known.has('TLS 1.3') ? 'with-1.3' : 'only', line);
  }

  /** An HMAC over the given hash. */
  mac(hash: CryptoMatch | null, line: number): void {
    if (hash) this.crypto({ ...hash, algorithm: hash.algorithm === 'SHA-2' ? 'HMAC' : hash.algorithm, name: `HMAC-${hash.name}` }, 'mac', line);
  }

  jwt(algorithm: string, line: number): void {
    const jwa = classifyJwa(algorithm);
    if (jwa) this.crypto(jwa, jwa.usage, line, { jwt: true });
  }

  /** Key exchange groups offered in TLS, in the order the project lists them. */
  tlsGroups(groups: readonly string[], line: number): void {
    const hybrid = groups.find((group) => /MLKEM/i.test(group));
    if (hybrid) return this.asset({ algorithm: 'HYBRID-KEM', name: hybrid }, 'key-exchange', line);
    if (groups.length === 0) return;
    this.finding('pqc/tls-classical-kex', line, groups.join(', '));
    for (const group of groups) this.asset(classifyKeyType(group) ?? ec('ECDH', group), 'key-exchange', line);
  }

  cipherList(value: string, line: number): void {
    const weak = weakSuites(value);
    if (weak.length === 0) return;
    this.finding('pqc/tls-weak-cipher', line, weak.join(', '));
    for (const suite of weak) {
      const cipher = /3DES|DES-CBC3/i.test(suite) ? '3des' : /RC4/i.test(suite) ? 'rc4' : /^DES|-DES/i.test(suite) ? 'des' : null;
      const match = cipher ? classifyCipher(cipher) : /MD5/i.test(suite) ? classifyHash('md5') : null;
      if (match) this.asset(match, 'cipher', line);
    }
  }
}

/** The rule that reports this use of an algorithm. Null when there is nothing to report. */
export function ruleForAsset({ algorithm, name, usage }: Pick<CryptoAsset, 'algorithm' | 'name' | 'usage'>): RuleId | null {
  if (algorithm === 'TLS-LEGACY') return name === 'TLS 1.0' ? 'pqc/tls-1.0' : name === 'TLS 1.1' ? 'pqc/tls-1.1' : 'pqc/sslv3';
  if (algorithm === 'TLS-1.2') return 'pqc/tls-1.2';
  return ALGORITHMS[algorithm].status === 'quantum-safe' ? null : ruleFor(algorithm, usage);
}

function ruleFor(algorithm: AlgorithmId, usage: CryptoUsage): RuleId {
  if (usage === 'library') return 'pqc/classical-library';
  if (usage === 'certificate') return 'pqc/classical-certificate';
  switch (algorithm) {
    case 'RSA':
      return usage === 'keygen' ? 'pqc/rsa-keygen' : usage === 'sign' ? 'pqc/classical-signature' : 'pqc/rsa-encryption';
    case 'EC':
      return 'pqc/ec-keygen';
    case 'ECDSA':
      return usage === 'keygen' ? 'pqc/ec-keygen' : 'pqc/classical-signature';
    case 'ECDH':
    case 'XDH':
      return 'pqc/ecdh';
    case 'DSA':
      return 'pqc/dsa';
    case 'DH':
      return 'pqc/dh';
    case 'EdDSA':
      return 'pqc/eddsa';
    case 'MD5':
      return 'pqc/md5';
    case 'SHA-1':
      return 'pqc/sha1';
    case 'SHA-224':
    case 'RIPEMD-160':
      return 'pqc/weak-hash';
    case 'DES':
    case '3DES':
    case 'RC4':
    case 'BLOWFISH':
      return 'pqc/weak-cipher';
    case 'AES-ECB':
      return 'pqc/ecb-mode';
    default:
      return 'pqc/classical-signature';
  }
}

function severityFor(match: CryptoMatch, usage: CryptoUsage): Severity | undefined {
  // RSA below 2048 bits is within reach of classical attacks today.
  if (match.algorithm === 'RSA' && match.parameter && Number(match.parameter) < 2048) return 'CRITICAL';
  // HMAC does not depend on collision resistance, so these are legacy rather than broken.
  if (usage === 'mac') return match.algorithm === 'MD5' ? 'MEDIUM' : 'LOW';
  return undefined;
}

const WEAK_SUITE_PART = /^(RC4|3DES|DES|CBC3|MD5|NULL|aNULL|eNULL|EXP|EXPORT\d*|LOW|ADH|AECDH|SEED|IDEA|RC2)$/;

function weakSuites(list: string): string[] {
  const suites = list.split(/[\s:,"']+/).filter((suite) => suite && !/^[!-]/.test(suite));
  return [...new Set(suites.filter((suite) => suite.replace(/^\+/, '').split(/[-+_]/).some((part) => WEAK_SUITE_PART.test(part))))];
}

export type Emit = (match: CryptoMatch | null, usage: CryptoUsage, options?: { jwt?: boolean; severity?: Severity }) => void;
export interface PatternRule {
  pattern: RegExp;
  apply: (groups: (string | undefined)[], emit: Emit, after: string) => void;
  /** Which end of the match names the reported line. A flag can sit lines below its command. */
  anchor: 'start' | 'end';
}
export const rule = (pattern: RegExp, apply: PatternRule['apply'], anchor: PatternRule['anchor'] = 'start'): PatternRule => ({ pattern, apply, anchor });

/** Text after a match, used to read arguments on the following lines. */
export const LOOKAHEAD = 400;

/** `lines` must index the original file, because `text` may have had line breaks masked. */
export function applyRules(text: string, lines: LineIndex, rules: readonly PatternRule[], out: Collector): void {
  for (const { pattern, apply, anchor } of rules) {
    for (const match of text.matchAll(pattern)) {
      const end = match.index + match[0].length;
      const line = lines.lineAt(anchor === 'end' ? end - 1 : match.index);
      const emit: Emit = (found, usage, options) => found && out.crypto(found, usage, line, options);
      apply(match.slice(1), emit, text.slice(end, end + LOOKAHEAD));
    }
  }
}

/** Text up to the parenthesis that closes the call whose `(` was just consumed. */
export function callArguments(after: string): string {
  let depth = 1;
  for (let i = 0; i < after.length; i++) {
    if (after[i] === '(') depth++;
    else if (after[i] === ')' && --depth === 0) return after.slice(0, i);
  }
  return after;
}
