import { classifyCipher, classifyHash, classifyKeyType, classifyTls, type CryptoMatch, ec, rsa } from '../algorithms.js';
import type { CryptoUsage, SourceFile } from '../types.js';
import { CodeScan, type Hit } from './code-scan.js';
import type { Collector } from './collector.js';

const key = (type: string, options = {}): CryptoMatch => classifyKeyType(type, options) as CryptoMatch;

/** Crates that provide one algorithm. Reported once per file, and only when no specific use was recognised. */
const CRATES: Record<string, [CryptoMatch, CryptoUsage]> = {
  rsa: [rsa(), 'library'],
  dsa: [key('dsa'), 'library'],
  p256: [ec('EC', 'P-256'), 'library'],
  p384: [ec('EC', 'P-384'), 'library'],
  p521: [ec('EC', 'P-521'), 'library'],
  k256: [ec('EC', 'secp256k1'), 'library'],
  secp256k1: [ec('EC', 'secp256k1'), 'library'],
  ecdsa: [ec('ECDSA'), 'library'],
  ed25519_dalek: [key('ed25519'), 'library'],
  x25519_dalek: [key('x25519'), 'library'],
  md5: [classifyHash('md5') as CryptoMatch, 'digest'],
  md4: [classifyHash('md4') as CryptoMatch, 'digest'],
  sha1: [classifyHash('sha1') as CryptoMatch, 'digest'],
  sha1_smol: [classifyHash('sha1') as CryptoMatch, 'digest'],
  ripemd: [classifyHash('ripemd160') as CryptoMatch, 'digest'],
  des: [classifyCipher('des') as CryptoMatch, 'cipher'],
  rc4: [classifyCipher('rc4') as CryptoMatch, 'cipher'],
  blowfish: [classifyCipher('blowfish') as CryptoMatch, 'cipher'],
  ml_kem: [{ algorithm: 'ML-KEM', name: 'ML-KEM' }, 'key-exchange'],
  ml_dsa: [{ algorithm: 'ML-DSA', name: 'ML-DSA' }, 'sign'],
  slh_dsa: [{ algorithm: 'SLH-DSA', name: 'SLH-DSA' }, 'sign'],
};

/** Elliptic-curve crates and calls overlap, so one of them is enough. */
const FAMILY: Partial<Record<CryptoMatch['algorithm'], string>> = { EC: 'curve', ECDSA: 'curve', ECDH: 'curve' };
const family = (algorithm: CryptoMatch['algorithm']): string => FAMILY[algorithm] ?? algorithm;

export function scanRust(file: SourceFile, out: Collector): void {
  const scan = new CodeScan(file, 'rust', out);
  // `use` lines only name things. The calls below them are what counts.
  scan.each(/^[ \t]*(?:pub(?:\([\w:\s]{1,40}\))?[ \t]+)?use[ \t]+/gm, (hit) => scan.claim(hit, `${scan.after(hit, 2000)};`.indexOf(';')));
  const emit = (match: CryptoMatch | null, usage: CryptoUsage, line: number): void => {
    if (match) out.crypto(match, usage, line);
  };

  scan.each(/\b(?:RsaPrivateKey::new(?:_with_exp)?|Rsa::generate(?:_with_e)?)\s*\(/g, (hit) => emit(rsa(/\b(\d{3,5})\b/.exec(scan.args(hit))?.[1]), 'keygen', hit.line));
  scan.each(/\b(?:Pkcs1v15Encrypt|Oaep::new(?:_with_label|_with_mgf_hash)?)\b/g, ({ line }) => emit(rsa(), 'encrypt', line));
  scan.each(/\b(?:Pkcs1v15Sign::new|Pss::new|(?:pkcs1v15|pss)::(?:Blinded)?(?:Signing|Verifying)Key|RSA_(?:PKCS1|PSS)_\w{1,60})\b/g, ({ line }) => emit(rsa(), 'sign', line));
  scan.each(/\bRSA_PKCS1_\w{0,30}SHA1_FOR_LEGACY_USE_ONLY\b/g, ({ line }) => emit(classifyHash('sha1'), 'digest', line));

  // ring and aws-lc-rs.
  scan.each(/\bEcdsaKeyPair::generate(?:_pkcs8)?\s*\(/g, (hit) => {
    const args = scan.args(hit);
    emit(ec('ECDSA', /\bECDSA_P(256|384|521)_/.exec(args)?.[1]?.replace(/^/, 'P-')), 'keygen', hit.line);
    scan.claim(hit, args.length);
  });
  scan.each(/\bECDSA_P(256|384|521)_SHA\w{1,40}\b/g, ({ groups: [curve], line }) => emit(ec('ECDSA', `P-${curve}`), 'sign', line));
  scan.each(/\bagreement::(X25519|ECDH_P256|ECDH_P384)\b/g, ({ groups: [name = ''], line }) => emit(name === 'X25519' ? key('x25519') : ec('ECDH', name.replace('ECDH_P', 'P-')), 'key-exchange', line));
  scan.each(/\bEd25519KeyPair::\w{1,40}|\bsignature::ED25519\b/g, ({ line }) => emit(key('ed25519'), 'sign', line));
  scan.each(/\bSHA1_FOR_LEGACY_USE_ONLY\b/g, ({ line }) => emit(classifyHash('sha1'), 'digest', line));

  // The openssl crate.
  scan.each(/\bEcGroup::from_curve_name\s*\(\s*Nid::(\w{1,40})/g, ({ groups: [curve = ''], line }) => emit(ec('EC', curve.replace(/^X9_62_/, '').toLowerCase()), 'keygen', line));
  scan.each(/\bDsa::generate\s*\(/g, ({ line }) => emit(key('dsa'), 'keygen', line));
  scan.each(/\bPKey::generate_(ed25519|ed448|x25519|x448)\b/g, ({ groups: [type = ''], line }) => emit(key(type), 'keygen', line));
  scan.each(/\bMessageDigest::(md5|sha1|sha224|sha256|sha384|sha512|ripemd160)\s*\(/g, ({ groups: [name = ''], line }) => emit(classifyHash(name), 'digest', line));
  scan.each(/\bCipher::((?:aes|des|rc4|bf|chacha20)\w{0,20})\s*\(/g, ({ groups: [name = ''], line }) => emit(classifyCipher(name.replace(/_/g, '-')), 'cipher', line));

  // RustCrypto. HMAC first, so the hash inside it is not reported on its own.
  scan.each(/\b(?:Simple)?Hmac(?:::)?<\s*(?:\w{1,40}::)?/g, (hit) => {
    const name = /^\w{1,40}/.exec(scan.after(hit, 40))?.[0] ?? '';
    out.mac(classifyHash(name), hit.line);
    scan.claim(hit, name.length);
  });
  scan.each(/\b(Md4|Md5|Sha1|Ripemd160|Sha224|Sha256|Sha384|Sha512|Sha3_(?:256|384|512))::(?:new|new_with_prefix|digest|default)\b/g, ({ groups: [name = ''], line }) => emit(classifyHash(name), 'digest', line));
  scan.each(/\b(?:md5::(?:compute|Context::new)|sha1(?:_smol)?::Sha1::from)\s*\(/g, (hit) => emit(classifyHash(/sha1/.test(scan.text.slice(hit.end - 30, hit.end)) ? 'sha1' : 'md5'), 'digest', hit.line));

  // PQ types carry their parameter set in the name.
  scan.each(/\b(?:MlKem|MlDsa)(512|768|1024|44|65|87)\b/g, ({ groups: [size = ''], line }) => emit(key(size.length > 2 ? `ml-kem-${size}` : `ml-dsa-${size}`), size.length > 2 ? 'key-exchange' : 'sign', line));
  scan.each(/\b(X25519MLKEM768|SECP256R1MLKEM768)\b/g, ({ groups: [name = ''], line }) => out.tlsGroups([name], line));

  scan.each(/\b(?:Protocol::(Tlsv1[0-3]|Sslv3)|SslVersion::(SSL3|TLS1(?:_[1-3])?)|tls::Version::(TLS_1_[0-3])|version::(TLS1[23]))\b(?!\s*(?:=>|\|))/g, (hit) => {
    const [native, openssl, reqwest, rustls] = hit.groups;
    const name = native?.replace(/^Tlsv1(\d)$/, 'TLS1_$1').replace(/^Sslv3$/, 'SSLv3') ?? openssl?.replace('SSL3', 'SSLv3') ?? reqwest?.replace('TLS_1', 'TLS1') ?? rustls?.replace(/^TLS1/, 'TLS1_') ?? '';
    const version = classifyTls(name);
    // The call that takes the version: min_protocol_version(Some(...)) or max_tls_version(...).
    const before = scan.text.slice(Math.max(0, hit.end - 100), hit.end).split(/[;{}]/).pop() ?? '';
    if (/[=!]=\s*[\w:]*$/.test(before) || !version) return;
    const bound = [...before.matchAll(/(min|max)_\w{0,20}(?:version|proto)/g)].pop()?.[1];
    out.tls(version, bound === 'min' || rustls ? 'min' : 'only', hit.line);
  });
  scan.each(/\b(danger_accept_invalid_(?:certs|hostnames))\s*\(\s*true\s*\)|\bSslVerifyMode::(NONE)\b/g, ({ groups: [method], line }) => out.finding('web/tls-verify-disabled', line, method ?? 'SslVerifyMode::NONE'));
  scan.each(/\bAlgorithm::((?:RS|PS|ES|HS)(?:256|384|512)|EdDSA)\b(?!\s*(?:=>|\|))/g, ({ groups: [algorithm = ''], line }) => out.jwt(algorithm, line));

  const seen = new Set(out.assets.map((asset) => family(asset.algorithm)));
  const reportCrate = ({ groups: [crate = ''], line }: Hit): void => {
    const entry = Object.hasOwn(CRATES, crate) ? CRATES[crate] : undefined;
    if (!entry || seen.has(family(entry[0].algorithm))) return;
    seen.add(family(entry[0].algorithm));
    emit(entry[0], entry[1], line);
  };
  scan.each(/(?<![\w:])(?:::)?([a-z]\w{1,40})::/g, reportCrate, { includeClaimed: true });
}
