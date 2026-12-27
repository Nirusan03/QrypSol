import { classifyCipher, classifyHash, classifyKeyType, classifyTls, type CryptoMatch, ec, rsa } from '../algorithms.js';
import type { CryptoUsage, SourceFile } from '../types.js';
import { CodeScan, type Hit } from './code-scan.js';
import type { Collector } from './collector.js';

const X = 'golang.org/x/crypto/';

/** What a package provides, and how an import counts when no call into the package was recognised. */
interface GoPackage {
  algorithm: CryptoMatch;
  usage: CryptoUsage;
}
const provides = (algorithm: CryptoMatch | null, usage: CryptoUsage = 'library'): GoPackage => ({ algorithm: algorithm as CryptoMatch, usage });
const CURVE_25519 = classifyKeyType('x25519') as CryptoMatch;
const ED25519 = classifyKeyType('ed25519') as CryptoMatch;
const PASSWORD_KDF = (name: string): CryptoMatch => ({ algorithm: 'PASSWORD-KDF', name });

const PACKAGES: Record<string, GoPackage | null> = {
  'crypto/rsa': provides(rsa()),
  'crypto/ecdsa': provides(ec('ECDSA')),
  'crypto/elliptic': provides(ec('EC')),
  'crypto/ecdh': provides(ec('ECDH')),
  'crypto/ed25519': provides(ED25519),
  [`${X}ed25519`]: provides(ED25519),
  [`${X}curve25519`]: provides(CURVE_25519),
  'crypto/dsa': provides(classifyKeyType('dsa')),
  'crypto/md5': provides(classifyHash('md5'), 'digest'),
  [`${X}md4`]: provides(classifyHash('md4'), 'digest'),
  'crypto/sha1': provides(classifyHash('sha1'), 'digest'),
  [`${X}ripemd160`]: provides(classifyHash('ripemd160'), 'digest'),
  'crypto/des': provides(classifyCipher('des'), 'cipher'),
  'crypto/rc4': provides(classifyCipher('rc4'), 'cipher'),
  [`${X}blowfish`]: provides(classifyCipher('blowfish'), 'cipher'),
  [`${X}chacha20poly1305`]: provides(classifyCipher('chacha20'), 'cipher'),
  [`${X}bcrypt`]: provides(PASSWORD_KDF('bcrypt'), 'kdf'),
  [`${X}scrypt`]: provides(PASSWORD_KDF('scrypt'), 'kdf'),
  [`${X}argon2`]: provides(PASSWORD_KDF('Argon2'), 'kdf'),
  'crypto/aes': provides({ algorithm: 'AES', name: 'AES' }, 'cipher'),
  'crypto/mlkem': provides({ algorithm: 'ML-KEM', name: 'ML-KEM' }, 'key-exchange'),
  'crypto/mldsa': provides({ algorithm: 'ML-DSA', name: 'ML-DSA' }, 'sign'),
  // Reported only where a function is used.
  'crypto/sha256': null,
  'crypto/sha512': null,
  'crypto/sha3': null,
  'crypto/hmac': null,
  crypto: null,
};

type Handler = (scan: CodeScan, hit: Hit, method: string) => void;
const emit =
  (match: CryptoMatch | null, usage: CryptoUsage): Handler =>
  (scan, hit) => {
    if (match) scan.out.crypto(match, usage, hit.line);
  };

const CURVE = /\belliptic\.P(224|256|384|521)\b/;
const digest: Handler = (scan, hit, method) => {
  // sha256.New224 and sha512.Sum384 name the hash that is really used.
  const [name, size] = [hit.groups[0] ?? '', /(224|256|384|512)/.exec(method)?.[1]];
  const match = classifyHash(name === 'sha3' ? `sha3${size}` : size ? `sha${size}` : name);
  if (match) scan.out.crypto(match, 'digest', hit.line);
};

/** `package.Function`, by the last part of the import path. */
const FUNCTIONS: Record<string, { pattern: RegExp; handle: Handler }[]> = {
  rsa: [
    {
      pattern: /^Generate(?:MultiPrime)?Key$/,
      handle: (scan, hit) => scan.out.crypto(rsa(/(\d{3,5})\s*,?\s*$/.exec(scan.args(hit))?.[1]), 'keygen', hit.line),
    },
    { pattern: /^(?:Sign|Verify)(?:PKCS1v15|PSS)$/, handle: emit(rsa(), 'sign') },
    { pattern: /^(?:En|De)crypt(?:OAEP|PKCS1v15)/, handle: emit(rsa(), 'encrypt') },
  ],
  ecdsa: [
    {
      pattern: /^GenerateKey$/,
      handle: (scan, hit) => {
        const args = scan.args(hit);
        const variable = /^\s*(\w{1,80})\s*,/.exec(args)?.[1];
        const curve = CURVE.exec(args)?.[1] ?? (variable && goCurves(scan).get(variable));
        scan.out.crypto(ec('ECDSA', curve ? `P-${curve}` : undefined), 'keygen', hit.line);
      },
    },
    { pattern: /^(?:Sign|Verify)(?:ASN1)?$/, handle: emit(ec('ECDSA'), 'sign') },
  ],
  elliptic: [{ pattern: /^GenerateKey$/, handle: (scan, hit) => scan.out.crypto(ec('EC', CURVE.exec(scan.args(hit))?.[0].replace('elliptic.P', 'P-')), 'keygen', hit.line) }],
  ecdh: [
    { pattern: /^X25519$/, handle: emit(CURVE_25519, 'key-exchange') },
    { pattern: /^P(?:256|384|521)$/, handle: (scan, hit, method) => scan.out.crypto(ec('ECDH', method.replace('P', 'P-')), 'key-exchange', hit.line) },
  ],
  curve25519: [{ pattern: /^(?:X25519|ScalarMult|ScalarBaseMult)$/, handle: emit(CURVE_25519, 'key-exchange') }],
  ed25519: [
    { pattern: /^(?:GenerateKey|NewKeyFromSeed)$/, handle: emit(ED25519, 'keygen') },
    { pattern: /^(?:Sign|Verify|VerifyWithOptions)$/, handle: emit(ED25519, 'sign') },
  ],
  dsa: [
    { pattern: /^Generate(?:Key|Parameters)$/, handle: emit(classifyKeyType('dsa'), 'keygen') },
    { pattern: /^(?:Sign|Verify)$/, handle: emit(classifyKeyType('dsa'), 'sign') },
  ],
  des: [
    { pattern: /^NewCipher$/, handle: emit(classifyCipher('des'), 'cipher') },
    { pattern: /^NewTripleDESCipher$/, handle: emit(classifyCipher('3des'), 'cipher') },
  ],
  rc4: [{ pattern: /^NewCipher$/, handle: emit(classifyCipher('rc4'), 'cipher') }],
  blowfish: [{ pattern: /^New(?:Salted)?Cipher$/, handle: emit(classifyCipher('blowfish'), 'cipher') }],
  hmac: [
    {
      pattern: /^New$/,
      handle: (scan, hit) => {
        const args = scan.args(hit);
        const [, name, method] = /^\s*(\w{1,20})\.(New\w{0,8})\b/.exec(args) ?? [];
        const size = /(224|256|384|512)/.exec(method ?? '')?.[1];
        scan.out.mac(classifyHash(size ? `sha${size}` : (name ?? '')), hit.line);
        scan.claim(hit, args.indexOf(',') + 1);
      },
    },
  ],
  mlkem: [
    {
      pattern: /^(?:GenerateKey|New(?:En|De)capsulationKey)(?:768|1024)$/,
      handle: (scan, hit, method) => scan.out.crypto(classifyKeyType(`ml-kem-${/\d+$/.exec(method)?.[0]}`) as CryptoMatch, 'key-exchange', hit.line),
    },
  ],
  mldsa: [{ pattern: /^MLDSA(?:44|65|87)$/, handle: (scan, hit, method) => scan.out.crypto(classifyKeyType(method.toLowerCase()) as CryptoMatch, 'sign', hit.line) }],
  // crypto.SHA1.New(), or crypto.MD5 passed to a signing function.
  crypto: [{ pattern: /^(?:MD5|SHA1|RIPEMD160)$/, handle: (scan, hit, method) => scan.out.crypto(classifyHash(method) as CryptoMatch, 'digest', hit.line) }],
};
for (const name of ['md5', 'md4', 'sha1', 'ripemd160', 'sha256', 'sha512', 'sha3']) FUNCTIONS[name] = [{ pattern: /^(?:New|Sum)(?:\d{3})?$/, handle: digest }];

/** `curve := elliptic.P256()` */
const goCurves = (scan: CodeScan): Map<string, string> => scan.constants(/\b(\w{1,80})[ \t]*:?=[ \t]*elliptic\.P(224|256|384|521)\(\)/g);

const lastPart = (path: string): string => (/^v\d+$/.test(path.slice(path.lastIndexOf('/') + 1)) ? lastPart(path.slice(0, path.lastIndexOf('/'))) : path.slice(path.lastIndexOf('/') + 1));

export function scanGo(file: SourceFile, out: Collector): void {
  const scan = new CodeScan(file, 'go', out);
  // Snippets without imports are read as if every standard package were imported under its own name.
  const packages = new Map(Object.keys(PACKAGES).map((path) => [lastPart(path), path]));
  const imports: { path: string; line: number }[] = [];
  scan.each(/^[ \t]*(?:import[ \t]+)?(?:([\w.]{1,80})[ \t]+)?"([\w./-]{1,200})"[ \t]*$/gm, ({ groups: [alias, path = ''], line }) => {
    packages.set(alias ?? lastPart(path), path);
    if (PACKAGES[path]) imports.push({ path, line });
  });

  const used = new Set<string>();
  scan.each(/(?<![\w.])(\w{1,80})\.([A-Z]\w{0,80})\b(?:[ \t]*\()?/g, (hit) => {
    const path = packages.get(hit.groups[0] ?? '') ?? '';
    if (!(path in PACKAGES)) return;
    const method = hit.groups[1] ?? '';
    const name = lastPart(path);
    const known = FUNCTIONS[name]?.find(({ pattern }) => pattern.test(method));
    if (!known) return;
    used.add(path);
    known.handle(scan, { ...hit, groups: [name] }, method);
  });
  // Go rejects unused imports, so a package without a recognised call is still in use somewhere in the file.
  for (const { path, line } of imports) {
    const { algorithm, usage } = PACKAGES[path] as GoPackage;
    const covered = used.has(path) || (path === 'crypto/elliptic' && (used.has('crypto/ecdsa') || used.has('crypto/ecdh')));
    if (!covered) out.crypto(algorithm, usage, line);
  }

  scan.each(/\b(\w{1,80})(?:[ \t]+uint16)?[ \t]*(?::=|[:=])[ \t]*(?:uint16\()?tls\.Version(TLS1[0-3]|SSL30)\b/g, ({ groups: [name = '', version = ''], line }) => {
    const parsed = version === 'SSL30' ? 'SSLv3' : classifyTls(`Version${version}`);
    if (parsed) out.tls(parsed, /max/i.test(name) ? 'only' : 'min', line);
  });
  scan.each(/\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{([^}]{0,1000})\}/g, ({ groups: [list = ''], line }) =>
    out.tlsGroups([...list.matchAll(/\btls\.(?:Curve)?(\w+)/g)].map((group) => (group[1] as string).replace(/^P(?=\d)/, 'P-')), line),
  );
  scan.each(/\btls\.(TLS_\w{1,80})\b/g, ({ groups: [suite = ''], line }) => out.cipherList(suite, line));
  scan.each(/\bInsecureSkipVerify\s*[:=]\s*true\b/g, ({ line }) => out.finding('web/tls-verify-disabled', line, 'InsecureSkipVerify'));
  // golang-jwt, go-jose and lestrrat-go/jwx.
  scan.each(/\b(?:SigningMethod|jose\.|jwa\.)((?:RS|PS|ES|HS)(?:256|384|512)|EdDSA)\b/g, ({ groups: [algorithm = ''], line }) => out.jwt(algorithm, line));
}
