import { aesEcb, classifyCipher, classifyHash, classifyKeyType, classifyTls, type CryptoMatch, ec } from '../algorithms.js';
import type { SourceFile } from '../types.js';
import { CodeScan, type Hit } from './code-scan.js';
import type { Collector } from './collector.js';

const quoted = /["']([\w./-]{1,60})["']/;

export function scanRuby(file: SourceFile, out: Collector): void {
  const scan = new CodeScan(file, 'ruby', out);
  /** Ruby calls can leave the parentheses out. Then the arguments run to the end of the line. */
  const args = (hit: Hit): string => (scan.text[hit.end - 1] === '(' ? scan.args(hit) : (scan.after(hit).split('\n')[0] as string));

  scan.each(/\bOpenSSL::HMAC\.\w{1,20}(?:[ \t]*\(|[ \t]+)/g, (hit) => {
    const first = args(hit).split(',')[0] as string;
    out.mac(classifyHash(quoted.exec(first)?.[1] ?? /\bDigest::(\w{1,10})/.exec(first)?.[1] ?? ''), hit.line);
    scan.claim(hit, first.length);
  });
  // Digest::MD5.hexdigest and OpenSSL::Digest::SHA1.new
  scan.each(/\bDigest::(MD5|MD4|SHA1|RMD160|SHA224|SHA256|SHA384|SHA512)\b/g, ({ groups: [name = ''], line }) => out.crypto(classifyHash(name) as CryptoMatch, 'digest', line));
  scan.each(/\bDigest(?:::Digest)?\.(?:new|digest|hexdigest|base64digest)(?:[ \t]*\(|[ \t]+)/g, (hit) => {
    const digest = classifyHash(quoted.exec(args(hit).split(',')[0] as string)?.[1] ?? '');
    if (digest) out.crypto(digest, 'digest', hit.line);
  });
  scan.each(/(?<![\w.:@$]|\bdef[ \t]{1,4})(md5|sha1)[ \t]*\(/g, ({ groups: [name = ''], line }) => out.crypto(classifyHash(name) as CryptoMatch, 'digest', line));

  scan.each(/\bOpenSSL::PKey::(RSA|EC|DSA|DH)\.(new|generate)\b(?:[ \t]*\(|[ \t]+)?/g, (hit) => {
    const [type = '', method] = hit.groups;
    const first = args(hit).split(',')[0] as string;
    const bits = /^\s*(\d{3,5})\b/.exec(first)?.[1];
    const curve = /^\s*["']((?:prime|secp|sect|P-|brainpool)[\w-]{1,30})["']/.exec(first)?.[1];
    // RSA.new with a PEM string loads an existing key.
    const creates = method === 'generate' || bits !== undefined || curve !== undefined;
    const key = type === 'EC' ? ec('EC', curve) : (classifyKeyType(type, bits ? { bits } : {}) as CryptoMatch);
    out.crypto(key, creates ? 'keygen' : 'certificate', hit.line);
  });
  scan.each(/\bOpenSSL::PKey\.generate_key(?:[ \t]*\(|[ \t]+)/g, (hit) => {
    const options = args(hit);
    const bits = /\brsa_keygen_bits["']?\s*(?::|=>)\s*(\d{3,5})/.exec(options)?.[1];
    const key = classifyKeyType(quoted.exec(options)?.[1] ?? '', bits ? { bits } : {});
    if (key) out.crypto(key, 'keygen', hit.line);
  });

  scan.each(/\bOpenSSL::Cipher(?:::Cipher)?\.new(?:[ \t]*\(|[ \t]+)/g, (hit) => {
    const cipher = classifyCipher(quoted.exec(args(hit))?.[1] ?? '');
    if (cipher) out.crypto(cipher, 'cipher', hit.line);
  });
  // OpenSSL::Cipher::AES.new(128, :ECB) and OpenSSL::Cipher::AES256.new(:GCM)
  scan.each(/\bOpenSSL::Cipher::(AES|DES|BF|RC4)(128|192|256)?\.new\b(?:[ \t]*\(|[ \t]+)?/g, (hit) => {
    const [family = '', fixed] = hit.groups;
    const options = args(hit);
    const bits = fixed ?? /\b(128|192|256)\b/.exec(options)?.[1];
    const mode = /:(\w{3,4})\b/.exec(options)?.[1]?.toLowerCase();
    if (family !== 'AES') return out.crypto(classifyCipher(family) as CryptoMatch, 'cipher', hit.line);
    if (mode === 'ecb') return out.crypto(aesEcb(bits), 'cipher', hit.line);
    if (bits) out.crypto(classifyCipher(`aes-${bits}${mode ? `-${mode}` : ''}`) as CryptoMatch, 'cipher', hit.line);
  });
  scan.each(/\bBCrypt::Password\.create\b/g, ({ line }) => out.crypto({ algorithm: 'PASSWORD-KDF', name: 'bcrypt' }, 'kdf', line));

  scan.each(/\bJWT\.(?:encode|decode)(?:[ \t]*\(|[ \t]+)/g, (hit) => {
    const text = args(hit);
    for (const [, algorithm] of text.matchAll(/["']((?:RS|PS|ES|HS)(?:256K?|384|512)|EdDSA)["']/g)) out.jwt(algorithm as string, hit.line);
  });
  scan.each(/\b(ssl_version|min_version|max_version)\b[ \t]*(?:=>|[:=])[ \t]*(?::|OpenSSL::SSL::|["'])(SSLv[23]|TLSv?1(?:_[0-3])?)(?:_VERSION)?\b/g, ({ groups: [name, version = ''], line }) => {
    const parsed = classifyTls(version);
    if (parsed) out.tls(parsed, name === 'min_version' ? 'min' : 'only', line);
  });
  scan.each(/(?<![=!]=[ \t]{0,4})\bOpenSSL::SSL::VERIFY_NONE\b(?![ \t]{0,4}[=!]=)/g, ({ line }) => out.finding('web/tls-verify-disabled', line, 'VERIFY_NONE'));
  scan.each(/\bverify_ssl\b[ \t]*(?:=>|[:=])[ \t]*false\b/g, ({ line }) => out.finding('web/tls-verify-disabled', line, 'verify_ssl: false'));
}
