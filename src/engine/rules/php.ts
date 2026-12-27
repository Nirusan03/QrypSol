import { classifyCipher, classifyHash, classifyKeyType, classifyTls, type CryptoMatch, ec, rsa } from '../algorithms.js';
import type { SourceFile } from '../types.js';
import { CodeScan } from './code-scan.js';
import type { Collector } from './collector.js';

/** A plain function call: not a method, not a definition, and not part of a longer name. */
const call = (names: string): RegExp => new RegExp(`(?<![\\w$>:\\\\]|\\bfunction\\s{1,4})\\\\?(${names})\\s*\\(`, 'gi');

const quoted = /["']([\w./-]{1,60})["']/;

export function scanPhp(file: SourceFile, out: Collector): void {
  const scan = new CodeScan(file, 'php', out);
  /** `$config = [...]`, for options that are passed as a variable. */
  const arrays = new Map<string, string>();
  scan.each(/\$(\w{1,80})\s*=\s*(?:\[|array\s*\()/gi, (hit) => {
    arrays.set(hit.groups[0] as string, scan.after(hit).split(';')[0] as string);
  });

  scan.each(call('md5|sha1|md5_file|sha1_file'), ({ groups: [name = ''], line }) => out.crypto(classifyHash(name.replace(/_file$/i, '')) as CryptoMatch, 'digest', line));
  scan.each(call('hash|hash_file|hash_init|hash_hmac|hash_hmac_file|hash_pbkdf2'), (hit) => {
    const match = classifyHash(quoted.exec(scan.args(hit).split(',')[0] as string)?.[1] ?? '');
    if (/hmac|pbkdf2/i.test(hit.groups[0] as string)) out.mac(match, hit.line);
    else if (match) out.crypto(match, 'digest', hit.line);
  });

  scan.each(call('openssl_pkey_new'), (hit) => {
    const args = scan.args(hit);
    const options = /^\s*\$/.test(args) ? (arrays.get(/\$(\w+)/.exec(args)?.[1] ?? '') ?? '') : args;
    const type = /\bOPENSSL_KEYTYPE_(\w+)/.exec(options)?.[1] ?? 'RSA';
    const bits = /["']private_key_bits["']\s*=>\s*(\d{3,5})/.exec(options)?.[1];
    const curve = /["']curve_name["']\s*=>\s*["']([\w-]{1,40})["']/.exec(options)?.[1];
    const key = classifyKeyType(type, { ...(bits ? { bits } : {}), ...(curve ? { curve } : {}) });
    if (key) out.crypto(key, 'keygen', hit.line);
  });
  scan.each(call('openssl_sign|openssl_verify'), (hit) => {
    out.crypto({ algorithm: 'RSA/ECDSA', name: 'RSA or ECDSA signature' }, 'sign', hit.line);
    const hash = /\bOPENSSL_ALGO_(MD5|MD4|SHA1)\b|["'](md5|sha1)["']/i.exec(scan.args(hit));
    if (hash) out.crypto(classifyHash((hash[1] ?? hash[2]) as string) as CryptoMatch, 'digest', hit.line);
  });
  scan.each(call('openssl_(?:public|private)_(?:en|de)crypt'), ({ line }) => out.crypto(rsa(), 'encrypt', line));
  scan.each(call('openssl_(?:en|de)crypt'), (hit) => {
    const cipher = classifyCipher(quoted.exec(scan.args(hit).split(',')[1] ?? '')?.[1] ?? '');
    if (cipher) out.crypto(cipher, 'cipher', hit.line);
  });
  scan.each(/\bMCRYPT_(DES|3DES|TRIPLEDES|BLOWFISH|ARCFOUR)\b/g, ({ groups: [name = ''], line }) => out.crypto(classifyCipher(name) as CryptoMatch, 'cipher', line));
  scan.each(call('password_hash'), ({ line }) => out.crypto({ algorithm: 'PASSWORD-KDF', name: 'password_hash' }, 'kdf', line));
  scan.each(call('sodium_crypto_sign_keypair|sodium_crypto_sign_detached|sodium_crypto_sign'), ({ line }) => out.crypto(classifyKeyType('ed25519') as CryptoMatch, 'sign', line));
  scan.each(call('sodium_crypto_(?:box|kx)_keypair|sodium_crypto_scalarmult'), ({ line }) => out.crypto(classifyKeyType('x25519') as CryptoMatch, 'key-exchange', line));

  // phpseclib.
  scan.each(/\b(RSA|EC|DSA)::createKey\s*\(/g, (hit) => {
    const args = scan.args(hit);
    const type = hit.groups[0];
    out.crypto(type === 'RSA' ? rsa(/\b(\d{3,5})\b/.exec(args)?.[1]) : type === 'EC' ? ec('EC', quoted.exec(args)?.[1]) : (classifyKeyType('dsa') as CryptoMatch), 'keygen', hit.line);
  });
  // firebase/php-jwt.
  scan.each(/\b(?:JWT::encode|new\s+\\?(?:[\w]{1,40}\\){0,6}Key)\s*\(/g, (hit) => {
    const algorithm = /,\s*["']((?:RS|PS|ES|HS)(?:256K?|384|512)|EdDSA)["']/.exec(scan.args(hit))?.[1];
    if (algorithm) out.jwt(algorithm, hit.line);
  });

  scan.each(/\bCURL_SSLVERSION_(MAX_)?(TLSv1(?:_[0-3])?|SSLv[23])\b/g, ({ groups: [max, version = ''], line }) => {
    const parsed = classifyTls(version);
    if (parsed) out.tls(parsed, max ? 'only' : 'min', line);
  });
  scan.each(/\bSTREAM_CRYPTO_METHOD_((?:TLSv1_[0-3]|SSLv[23])(?:_(?:CLIENT|SERVER))[^;,)]{0,300})/g, (hit) => {
    out.tlsList([...(hit.groups[0] ?? '').matchAll(/TLSv1_[0-3]|SSLv[23]/g)].map((version) => classifyTls(version[0])), hit.line);
    scan.claim({ ...hit, end: hit.end - (hit.groups[0] ?? '').length }, (hit.groups[0] ?? '').length);
  });
  scan.each(/\b(CURLOPT_SSL_VERIFY(?:PEER|HOST))\s*(?:,|=>)\s*(?:false|0)\b/gi, ({ groups: [option = ''], line }) => out.finding('web/tls-verify-disabled', line, option));
  // stream_context_create, and Guzzle's `verify`. The name is too common to report without an HTTP client nearby.
  const httpClient = /\bGuzzleHttp\b|\bHttp::|\bHttpClient\b/.test(scan.text);
  scan.each(/[ \t[(,]["'](verify_peer|verify)["']\s*=>\s*false\b/gi, ({ groups: [name = ''], line }) => {
    if (httpClient || /peer/i.test(name)) out.finding('web/tls-verify-disabled', line, `${name} => false`);
  });
}
