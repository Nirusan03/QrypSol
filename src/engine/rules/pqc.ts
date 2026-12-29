import { createPrivateKey, createPublicKey, type KeyObject, X509Certificate } from 'node:crypto';
import { aesEcb, classifyCipher, classifyHash, classifyJwa, classifyKeyType, classifyTls, type CryptoMatch, ec, rsa } from '../algorithms.js';
import type { AstHit, CryptoHit } from '../ast.js';
import { type FileKind, isJson } from '../filetype.js';
import { joinContinuations, LineIndex, maskHashComments, maskPython } from '../text.js';
import type { RawFinding, RuleOutput, Severity, SourceFile } from '../types.js';
import { applyRules, callArguments, Collector, type PatternRule, rule } from './collector.js';
import { CODE_SCANNERS } from './languages.js';

// ------------------------------------------------------------------- Python

const keySize = (args: string): string | undefined => /key_size\s*=\s*(\d+)/.exec(args)?.[1] ?? /(?:^|bits\s*=\s*)\s*(\d{3,5})\b/.exec(args)?.[1];
const pyHash = (name: string, args: string, after = ''): [CryptoMatch | null, { severity?: Severity }] => [
  // sha1().digest_size only asks for a number. Nothing is hashed.
  /^\s*\)\.(?:digest_size|block_size|name)\b/.test(after) ? null : classifyHash(name),
  // The author has declared that this digest is not a security control.
  /usedforsecurity\s*=\s*False/.test(args) ? { severity: 'LOW' } : {},
];

const PYTHON_RULES: PatternRule[] = [
  rule(/\brsa\.generate_private_key\s*\(/g, (_, emit, after) => emit(rsa(keySize(callArguments(after))), 'keygen')),
  rule(/\brsa\.newkeys\s*\(/g, (_, emit, after) => emit(rsa(keySize(callArguments(after))), 'keygen')),
  rule(/\bRSA\.generate\s*\(/g, (_, emit, after) => emit(rsa(keySize(callArguments(after))), 'keygen')),
  rule(/\bRSAKey\.generate\s*\(/g, (_, emit, after) => emit(rsa(keySize(callArguments(after))), 'keygen')),
  rule(/\bec\.generate_private_key\s*\(/g, (_, emit, after) =>
    emit(ec('EC', /\bec\.(SEC[PT]\d+[RK]1)/.exec(callArguments(after))?.[1]), 'keygen'),
  ),
  rule(/\bECC\.generate\s*\(/g, (_, emit, after) => emit(ec('EC', /curve\s*=\s*["']([\w-]+)/.exec(callArguments(after))?.[1]), 'keygen')),
  rule(/\bECDSAKey\.generate\s*\(/g, (_, emit) => emit(ec('ECDSA'), 'keygen')),
  rule(/\bMLKEM(768|1024)PrivateKey\.(?:generate|from_seed_bytes)\s*\(/g, ([size], emit) => emit(classifyKeyType(`ml-kem-${size}`), 'key-exchange')),
  rule(/\b(Ed25519|Ed448)PrivateKey\.(?:generate|from_private_bytes)\s*\(/g, ([type], emit) => emit(classifyKeyType(type ?? ''), 'keygen')),
  rule(/\bdsa\.generate_(?:private_key|parameters)\s*\(|\bDSA\.generate\s*\(/g, (_, emit) => emit(classifyKeyType('dsa'), 'keygen')),
  rule(/\bdh\.generate_parameters\s*\(/g, (_, emit) => emit(classifyKeyType('dh'), 'keygen')),
  rule(/\bec\.ECDSA\s*\(/g, (_, emit) => emit(ec('ECDSA'), 'sign')),
  rule(/\bec\.ECDH\s*\(/g, (_, emit) => emit(ec('ECDH'), 'key-exchange')),
  rule(/\bpadding\.(?:PKCS1v15|PSS)\s*\(|\b(?:pkcs1_15|pss)\.new\s*\(/g, (_, emit) => emit(rsa(), 'sign')),
  rule(/\bpadding\.OAEP\s*\(|\bPKCS1_(?:OAEP|v1_5)\.new\s*\(/g, (_, emit) => emit(rsa(), 'encrypt')),
  rule(/\bDSS\.new\s*\(/g, (_, emit) => emit(ec('ECDSA'), 'sign')),
  rule(/\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+)\s*\(/g, ([name], emit, after) => {
    const [match, options] = pyHash(name ?? '', callArguments(after), after);
    emit(match, 'digest', options);
  }),
  rule(/\bhashlib\.new\s*\(\s*["']([\w-]+)["']/g, ([name], emit, after) => {
    const [match, options] = pyHash(name ?? '', callArguments(after));
    emit(match, 'digest', options);
  }),
  rule(/\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+)\s*\(/g, ([name], emit) => emit(classifyHash(name ?? ''), 'digest')),
  rule(/\b(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)\.new\s*\(/g, ([name], emit) => emit(classifyHash(name ?? ''), 'digest')),
  rule(/\bhmac\.(?:new|digest)\s*\(/g, (_, emit, after) => {
    const name = /(?:hashlib\.|["'])(md5|sha1|sha224|sha256|sha384|sha512)\b/i.exec(callArguments(after))?.[1];
    const match = name ? classifyHash(name) : null;
    if (match) emit({ ...match, algorithm: match.algorithm === 'SHA-2' ? 'HMAC' : match.algorithm, name: `HMAC-${match.name}` }, 'mac');
  }),
  rule(/\b(DES3|DES|ARC4|Blowfish)\.new\s*\(/g, ([name], emit) => emit(classifyCipher(name === 'DES3' ? '3des' : (name ?? '')), 'cipher')),
  rule(/\balgorithms\.(TripleDES|ARC4|Blowfish|AES128|AES256|ChaCha20)\s*\(/g, ([name], emit) =>
    emit(classifyCipher((name ?? '').replace(/^AES/, 'aes-')), 'cipher'),
  ),
  rule(/\bAES\.MODE_ECB\b|\bmodes\.ECB\s*\(/g, (_, emit) => emit(aesEcb(), 'cipher')),
  rule(/\bAESGCM\.generate_key\s*\(\s*(?:bit_length\s*=\s*)?(\d+)/g, ([bits], emit) => emit(classifyCipher(`aes-${bits}-gcm`), 'cipher')),
  rule(/\balg(?:orithm)?s?\w*["']?\s*[:=]\s*(?:[[(]\s*)?((?:["'][\w-]+["']\s*(?:,\s*)?)+)/gi, ([values], emit) => {
    for (const [, name] of (values ?? '').matchAll(/["']([\w-]+)["']/g)) {
      const jwa = classifyJwa(name as string);
      if (jwa) emit(jwa, jwa.usage, { jwt: true });
    }
  }),
  // jwt.encode(payload, key, "RS256")
  rule(/\bjwt\.encode\s*\(/g, (_, emit, after) => {
    const args = callArguments(after);
    if (/algorithm\s*=/.test(args)) return;
    const jwa = classifyJwa(/,\s*["']([A-Z]{2}\d{3})["']\s*(?:,|$)/.exec(args)?.[1] ?? '');
    if (jwa) emit(jwa, jwa.usage, { jwt: true });
  }),
];

/** Follows `from hashlib import md5 as m` and `import hashlib as h`. One rule covers every alias, however many there are. */
function pythonAliases(text: string): PatternRule[] {
  const names = new Map<string, string>();
  for (const [, imported] of text.matchAll(/^[ \t]*from\s+hashlib\s+import\s+\(?([\w\s,]{1,2000})/gm)) {
    for (const item of (imported ?? '').split(',')) {
      const parsed = /^\s*(\w+)(?:\s+as\s+(\w+))?\s*$/m.exec(item);
      if (parsed?.[1] && classifyHash(parsed[1])) names.set(parsed[2] ?? parsed[1], parsed[1]);
    }
  }
  for (const [, alias] of text.matchAll(/^[ \t]*import\s+hashlib\s+as\s+(\w+)/gm)) {
    for (const name of ['md5', 'sha1', 'sha224']) names.set(`${alias}.${name}`, name);
  }
  if (names.size === 0) return [];
  return [
    rule(/(?<![\w.])(\w+(?:\.\w+)?)\s*\(/g, ([local], emit, after) => {
      const name = names.get(local ?? '');
      if (!name) return;
      const [match, options] = pyHash(name, callArguments(after), after);
      emit(match, 'digest', options);
    }),
  ];
}

const PYTHON_TLS = /\bPROTOCOL_(SSLv2|SSLv3|TLSv1(?:_[12])?)\b|\b(minimum_version|maximum_version)\s*=\s*(?:ssl\.)?TLSVersion\.(SSLv3|TLSv1(?:_[123])?)\b/g;

/** X25519 next to ML-KEM is a hybrid, which is what QrypSol recommends. Both have to be in the same class or function. */
function scanPythonXdh(text: string, lines: LineIndex, out: Collector): void {
  let start = 0;
  for (const block of text.split(/^(?=class\b|def\b|async def\b|@)/m)) {
    const size = /\bMLKEM(768|1024)PrivateKey\b/.exec(block)?.[1];
    for (const match of block.matchAll(/\b(X25519|X448)PrivateKey\.(?:generate|from_private_bytes)\s*\(/g)) {
      const [type, line] = [match[1] as string, lines.lineAt(start + match.index)];
      if (size) out.asset({ algorithm: 'HYBRID-KEM', name: `${type}MLKEM${size}` }, 'key-exchange', line);
      else out.crypto(classifyKeyType(type) as CryptoMatch, 'keygen', line);
    }
    start += block.length;
  }
}

function scanPython(file: SourceFile, out: Collector): void {
  const text = maskPython(file.content);
  const lines = new LineIndex(text);
  applyRules(text, lines, [...PYTHON_RULES, ...pythonAliases(text)], out);
  scanPythonXdh(text, lines, out);
  for (const match of text.matchAll(PYTHON_TLS)) {
    const version = classifyTls(match[1] ?? match[3] ?? '');
    if (version) out.tls(version, match[2] === 'minimum_version' ? 'min' : 'only', lines.lineAt(match.index));
  }
  for (const match of text.matchAll(/\bset_ciphers\s*\(\s*["']([^"']+)["']/g)) out.cipherList(match[1] as string, lines.lineAt(match.index));
}

// ---------------------------------------------------- OpenSSL and ssh-keygen

/** Stays inside one shell command. */
const CMD = '[^\\n;&|]{0,2000}?';

const COMMAND_RULES: PatternRule[] = [
  rule(/\bopenssl["',\s]+genrsa\b([^\n;&|]*)/g, ([args], emit) => emit(rsa(/\b(\d{3,5})\b/.exec(args ?? '')?.[1] ?? 2048), 'keygen')),
  rule(/-newkey\s+(rsa|dsa|ec|ed25519|ed448|ml-dsa-\d+|slh-dsa-[\w-]+)(?::(\w+))?/gi, ([type, parameter], emit) =>
    emit(classifyKeyType(type ?? '', type?.toLowerCase() === 'rsa' ? { bits: parameter ?? 2048 } : {}), 'keygen'),
  ),
  rule(new RegExp(`\\bopenssl\\s+genpkey\\b${CMD}-algorithm\\s+([\\w-]+)([^\\n;&|]*)`, 'g'), ([type, rest], emit) => {
    const bits = /rsa_keygen_bits:(\d+)/.exec(rest ?? '')?.[1];
    const curve = /ec_paramgen_curve:([\w-]+)/.exec(rest ?? '')?.[1];
    emit(classifyKeyType(type ?? '', { ...(bits ? { bits } : {}), ...(curve ? { curve } : {}) }), 'keygen');
  }),
  rule(/\bopenssl\s+ecparam\b([^\n;&|]*)/g, ([args], emit) => {
    if (/-genkey\b/.test(args ?? '')) emit(ec('EC', /-name\s+([\w-]+)/.exec(args ?? '')?.[1]), 'keygen');
  }),
  rule(/\bopenssl\s+(?:gendsa|dsaparam)\b/g, (_, emit) => emit(classifyKeyType('dsa'), 'keygen')),
  rule(/\bopenssl\s+dhparam\b/g, (_, emit) => emit(classifyKeyType('dh'), 'keygen')),
  rule(new RegExp(`\\bopenssl\\s+(?:dgst|req|x509|ca|cms|smime)\\b${CMD}\\s-(md5|sha1)\\b`, 'g'), ([name], emit) => emit(classifyHash(name ?? ''), 'digest'), 'end'),
  rule(/\bopenssl\s+(md5|sha1)\b/g, ([name], emit) => emit(classifyHash(name ?? ''), 'digest')),
  rule(/(?<![\w-])(md5|sha1)sum\b/g, ([name], emit) => emit(classifyHash(name ?? ''), 'digest')),
  rule(/\bssh-keygen\b([^\n;&|]*)/g, ([args], emit) => {
    const type = /-t\s*["']?(rsa|dsa|ecdsa|ed25519)\b/.exec(args ?? '')?.[1];
    const bits = /-b\s*(\d+)/.exec(args ?? '')?.[1];
    if (type) emit(classifyKeyType(type, type === 'rsa' && bits ? { bits } : {}), 'keygen');
  }),
];

const CONFIG_RULES: PatternRule[] = [
  rule(/alg(?:orithm)?s?\b["']?\s*[:=]["'[\s]*([\w-]+)/gi, ([value], emit) => {
    const raw = value ?? '';
    const jwa = classifyJwa(raw);
    if (jwa) return emit(jwa, jwa.usage, { jwt: true });
    // cert-manager, Terraform tls_private_key and similar: `algorithm: RSA`.
    if (/^(RSA|ECDSA|ED25519)$/i.test(raw)) emit(classifyKeyType(raw), 'keygen');
  }),
];

function scanConfig(file: SourceFile, kind: FileKind, out: Collector): void {
  const text = isJson(file.path) ? file.content : maskHashComments(file.content);
  const rules = kind === 'shell' ? COMMAND_RULES : [...COMMAND_RULES, ...CONFIG_RULES];
  applyRules(joinContinuations(text), new LineIndex(text), rules, out);
  if (kind === 'nginx') scanNginx(text, out);
  else scanTlsLines(text, out);
}

// ------------------------------------------------------------------ TLS config

const TLS_TOKEN = /([-!+]?)\b(SSLv[23]|TLSv?1(?:[._][0-3])?|VersionTLS1[0-3])(?![\w.]{0,20}\d)/g;

function scanNginx(text: string, out: Collector): void {
  const lines = new LineIndex(text);
  for (const match of text.matchAll(/\b(?:\w+_)?ssl_(protocols|ciphers|ecdh_curve)\s([^;{}]{1,8000});/g)) {
    const value = match[2] as string;
    const start = match.index + match[0].indexOf(value);
    const line = lines.lineAt(start);
    if (match[1] === 'protocols') {
      const tokens = [...value.matchAll(TLS_TOKEN)];
      const modern = tokens.some((token) => classifyTls(token[2] as string) === 'TLS 1.3');
      for (const token of tokens) {
        const version = classifyTls(token[2] as string);
        if (version) out.tls(version, modern ? 'with-1.3' : 'only', lines.lineAt(start + token.index));
      }
    } else if (match[1] === 'ciphers') {
      out.cipherList(value, line);
    } else if (value.trim() !== 'auto') {
      out.tlsGroups(value.trim().split(/[\s:/"'?*]+/).filter(Boolean), line);
    }
  }
}

/** Apache, HAProxy, Traefik, Terraform, YAML and similar, one line at a time. */
function scanTlsLines(text: string, out: Collector): void {
  text.split('\n').forEach((content, index) => {
    const line = index + 1;
    const cipher = /\b(?:ssl|tls)?[-_]?cipher[-_]?(?:suites?|s|string|list)?\b["']?(?:\s*[:=]\s*|\s+)["']?([\w!+:@=-]{3,})/i.exec(content);
    if (cipher) out.cipherList(cipher[1] as string, line);

    const tokens = [...content.matchAll(TLS_TOKEN)].filter((token) => !/[-!]/.test(token[1] as string));
    if (tokens.length === 0) return;
    // Only settings count: `min_version: TLSv1.2`, `- TLSv1.2`, `SSLProtocol TLSv1`, `ssl-min-ver TLSv1.2`.
    const first = (tokens[0] as RegExpExecArray).index;
    const before = content.slice(0, first);
    if (!/[:=]["'[\s+]*$/.test(before) && !/^\s*-\s*["']?$/.test(before) && !/^\s*(?:SSLProtocol|ssl|Min|Max|bind|tune)[\w.-]*\b/i.test(before)) return;
    const versions = tokens.map((token) => classifyTls(token[2] as string)).filter((version) => version !== null);
    const minimum = /min/i.test(before);
    for (const version of new Set(versions)) out.tls(version, minimum || versions.includes('TLS 1.3') ? 'min' : 'only', line);
  });
}

// ------------------------------------------------------------------------- PEM

const PEM = /-----BEGIN ([A-Z0-9 ]{1,40})-----[^-]*(?:-(?!----)[^-]*)*-----END \1-----/g;
const PEM_LABELS: Record<string, string> = { RSA: 'rsa', EC: 'ec', DSA: 'dsa' };

function describeKey(key: KeyObject): CryptoMatch | null {
  const details = key.asymmetricKeyDetails ?? {};
  return classifyKeyType(key.asymmetricKeyType ?? '', {
    ...(details.modulusLength ? { bits: details.modulusLength } : {}),
    ...(details.namedCurve ? { curve: details.namedCurve } : {}),
  });
}

function scanPem(file: SourceFile, out: Collector): void {
  if (!file.content.includes('-----BEGIN ')) return;
  const lines = new LineIndex(file.content);
  for (const match of file.content.matchAll(PEM)) {
    const label = match[1] as string;
    const line = lines.lineAt(match.index);
    // Undo string concatenation. A bare + must stay, because it is a base64 character.
    const pem = match[0]
      .replace(/\\r|\\n/g, '\n')
      .replace(/["'`][ \t]*[+,]?[ \t]*$/gm, '')
      .replace(/^[ \t]*(?:\+[ \t]*)?["'`]|^[ \t]+/gm, '')
      .replace(/(?:\r?\n){2,}/g, '\n');
    const isPrivate = label.endsWith('PRIVATE KEY');
    if (!isPrivate && !/^(X509 |TRUSTED )?CERTIFICATE$|PUBLIC KEY$/.test(label)) continue;
    let key: CryptoMatch | null = null;
    try {
      key = describeKey(isPrivate ? createPrivateKey(pem) : label.endsWith('KEY') ? createPublicKey(pem) : new X509Certificate(pem).publicKey);
    } catch {
      // Encrypted, truncated or in a format Node cannot read. The label may still name the algorithm.
      key = classifyKeyType(PEM_LABELS[label.split(' ')[0] as string] ?? '');
    }
    if (!key) continue;
    // Private keys are already a CRITICAL secrets finding, so only record the algorithm here.
    if (isPrivate) out.asset(key, 'keygen', line);
    else out.crypto(key, 'certificate', line);
  }
}

// ------------------------------------------------------------------ JavaScript

/** Used only when Babel cannot parse a file. */
const FALLBACK_RULES: PatternRule[] = [
  rule(/\bgenerateKeyPair(?:Sync)?\s*\(\s*["'`]([\w-]+)["'`]/g, ([type], emit, after) => {
    const bits = /modulusLength\s*:\s*(\d+)/.exec(callArguments(after))?.[1];
    emit(classifyKeyType(type ?? '', bits ? { bits } : {}), 'keygen');
  }),
  rule(/\bcreateHash\s*\(\s*["'`]([\w-]+)["'`]/g, ([name], emit) => emit(classifyHash(name ?? ''), 'digest')),
  rule(/\bcreate(?:Sign|Verify)\s*\(/g, (_, emit) => emit({ algorithm: 'RSA/ECDSA', name: 'RSA or ECDSA signature' }, 'sign')),
  rule(/\bcreateECDH\s*\(/g, (_, emit) => emit(ec('ECDH'), 'key-exchange')),
  rule(/\bcreateDiffieHellman(?:Group)?\s*\(/g, (_, emit) => emit(classifyKeyType('dh'), 'key-exchange')),
  rule(/\bcreate(?:C|Dec)ipheriv\s*\(\s*["'`]([\w-]+)["'`]/g, ([name], emit) => emit(classifyCipher(name ?? ''), 'cipher')),
  rule(/\balg(?:orithm)?s?\s*:\s*(?:\[\s*)?["'`]([\w-]+)["'`]/gi, ([name], emit) => {
    const jwa = classifyJwa(name ?? '');
    if (jwa) emit(jwa, jwa.usage, { jwt: true });
  }),
];

function applyAstHits(hits: readonly AstHit[], out: Collector): void {
  for (const hit of hits) {
    if (hit.kind === 'crypto') out.crypto(toMatch(hit), hit.usage, hit.line, hit.jwt ? { jwt: true } : {});
    else if (hit.kind === 'tls') out.tls(hit.version, hit.bound, hit.line);
    else if (hit.kind === 'cipher-list') out.cipherList(hit.value, hit.line);
  }
}

const toMatch = ({ algorithm, name, parameter }: CryptoHit): CryptoMatch => ({ algorithm, name, ...(parameter === undefined ? {} : { parameter }) });

/** RFC 6455 has every WebSocket server hash this value with SHA-1. It protects nothing, so there is nothing to replace. */
const WEBSOCKET_ID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function withoutHandshake(findings: RawFinding[], content: string): RawFinding[] {
  if (!content.includes(WEBSOCKET_ID)) return findings;
  const lines = content.split('\n');
  // The value can follow on the next lines, as in createHash('sha1').update(key + id).
  return findings.filter(({ ruleId, line }) => ruleId !== 'pqc/sha1' || !lines.slice(line - 1, line + 2).join('\n').includes(WEBSOCKET_ID));
}

/** `ast` is null for files that are not JS/TS, and for JS/TS that did not parse. */
export function scanPqc(file: SourceFile, kind: FileKind, ast: readonly AstHit[] | null): RuleOutput {
  const out = new Collector(file.path);
  scanPem(file, out);
  if (kind === 'js' || kind === 'markup') {
    if (ast) applyAstHits(ast, out);
    else applyRules(file.content, new LineIndex(file.content), FALLBACK_RULES, out);
  } else if (kind === 'python') {
    scanPython(file, out);
  } else if (kind in CODE_SCANNERS) {
    CODE_SCANNERS[kind as keyof typeof CODE_SCANNERS](file, out);
  } else if (kind !== 'code' && kind !== 'text') {
    scanConfig(file, kind, out);
  }
  return { assets: out.assets, findings: withoutHandshake(out.findings, file.content) };
}
