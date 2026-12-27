import { aesEcb, classifyCipher, classifyHash, classifyKeyType, classifyTls, type CryptoMatch, ec, rsa } from '../algorithms.js';
import type { SourceFile } from '../types.js';
import { CodeScan, type Hit } from './code-scan.js';
import type { Collector } from './collector.js';

/** Key algorithm names of the Java Cryptography Architecture. They are not case-sensitive. */
function jcaKey(name: string, options: { bits?: string; curve?: string } = {}): CryptoMatch | null {
  const id = name.toUpperCase();
  if (id === 'RSA' || id === 'RSASSA-PSS') return rsa(options.bits);
  if (id === 'EC' || id === 'ECDSA') return ec('EC', options.curve);
  if (id === 'ECDH' || id === 'ECDHC') return ec('ECDH', options.curve);
  if (id === 'DIFFIEHELLMAN') return classifyKeyType('dh');
  if (id === 'XDH') return { algorithm: 'XDH', name: 'XDH' };
  // qrypsol-ignore pqc/jwt-classical a name to look for, not a use
  if (id === 'EDDSA') return { algorithm: 'EdDSA', name: 'EdDSA' };
  if (id === 'ML-KEM' || id === 'ML-DSA') return { algorithm: id, name: id };
  return classifyKeyType(id);
}

function jcaCipher(transformation: string, scan: CodeScan, line: number): void {
  const { out } = scan;
  const [algorithm = '', mode] = transformation.split('/');
  // RSA/ECB/... is only a naming convention. RSA has no block mode.
  if (/^RSA$/i.test(algorithm)) return out.crypto(rsa(), 'encrypt', line);
  if (/^ECIES/i.test(algorithm)) return out.crypto(ec('ECDH'), 'key-exchange', line);
  const aes = /^AES(?:_(128|192|256))?$/i.exec(algorithm);
  if (aes) {
    if (mode === undefined || /^ECB$/i.test(mode)) return out.crypto(aesEcb(aes[1]), 'cipher', line);
    return out.crypto((aes[1] && classifyCipher(`aes-${aes[1]}-${mode}`)) || { algorithm: 'AES', name: `AES-${mode.toUpperCase()}` }, 'cipher', line);
  }
  const password = /^PBEWith(\w{1,20}?)And(\w{1,20})/i.exec(algorithm);
  if (password) {
    const hash = classifyHash(password[1] as string);
    if (hash) out.crypto(hash, 'kdf', line);
  }
  const cipher = classifyCipher(password ? (password[2] as string) : algorithm);
  if (cipher) out.crypto(cipher, 'cipher', line);
}

const TLS_NAME = /"(SSLv3|TLSv1(?:\.[1-3])?)"|\b(TLS_1_[0-3]|SSL_3_0)\b/g;
const tlsVersions = (text: string): ReturnType<typeof classifyTls>[] =>
  [...text.matchAll(TLS_NAME)].map(([, name, constant]) => classifyTls(name ?? (constant === 'SSL_3_0' ? 'SSLv3' : (constant ?? '').replace('TLS_1', 'TLS1'))));

export function scanJvm(file: SourceFile, out: Collector, language: 'java' | 'kotlin'): void {
  const scan = new CodeScan(file, language, out);
  const constants = scan.constants(/\b(?:String|va[lr])\s+(\w{1,80})\s*(?::\s*String\s*)?=\s*"([^"\n]{1,80})"/g);
  // Android's KeyProperties.
  constants.set('KEY_ALGORITHM_RSA', 'RSA').set('KEY_ALGORITHM_EC', 'EC');

  scan.each(
    /\b(KeyPairGenerator|KeyAgreement|KeyFactory|KeyGenerator|Signature|MessageDigest|Mac|Cipher|SSLContext)\s*\.\s*getInstance\s*\(\s*(?:"([^"\n]{1,80})"|([\w.]{1,80}))/g,
    (hit) => {
      const [service, literal, reference] = hit.groups;
      const name = literal ?? constants.get((reference ?? '').split('.').pop() ?? '');
      if (name) getInstance(scan, hit, service as string, name);
    },
  );

  // Commons Codec and Guava.
  scan.each(/\b(?:DigestUtils|Hashing)\.(md5|sha1|sha)(?:Hex|DigestAsHex)?\s*\(/g, ({ groups: [name = ''], line }) => out.crypto(classifyHash(name) as CryptoMatch, 'digest', line));
  scan.each(/\b(?:setE|e)nabledProtocols\b([^;)}]{0,400})/g, ({ groups: [list = ''], line }) => out.tlsList(tlsVersions(list), line));
  scan.each(/\btlsVersions\s*\(([^;)]{0,400})/g, ({ groups: [list = ''], line }) => out.tlsList(tlsVersions(list), line));
  // JJWT and Nimbus, then Auth0.
  scan.each(/\b(?:SignatureAlgorithm|Jwts\.SIG|JWSAlgorithm)\.((?:RS|PS|ES|HS)(?:256|384|512)|EdDSA)\b/g, ({ groups: [algorithm = ''], line }) => out.jwt(algorithm, line));
  scan.each(/\bAlgorithm\.(RSA|ECDSA|HMAC)(256|384|512)\s*\(/g, ({ groups: [family = '', size], line }) =>
    out.jwt(`${{ RSA: 'RS', ECDSA: 'ES', HMAC: 'HS' }[family]}${size}`, line),
  );
  scan.each(/\b(NoopHostnameVerifier|InsecureTrustManagerFactory)\.INSTANCE\b|\b(ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy)\b(?!\s*;)/g, ({ groups, line }) =>
    out.finding('web/tls-verify-disabled', line, (groups[0] ?? groups[1]) as string),
  );
  // A trust manager with an empty check, in Java and in Kotlin.
  scan.each(/\b(checkServerTrusted)\s*\([^(){}]{0,400}\)\s*(?:throws\s+[\w.]{1,80}\s*)?(?::\s*Unit\s*)?(?:\{\s*(?:return;\s*)?\}|=\s*Unit\b)/g, ({ groups: [name = ''], line }) =>
    out.finding('web/tls-verify-disabled', line, `empty ${name}`),
  );
}

function getInstance(scan: CodeScan, hit: Hit, service: string, name: string): void {
  const { out } = scan;
  const { line } = hit;
  const emitKey = (usage: 'key-exchange' | 'certificate'): void => {
    const key = jcaKey(service === 'KeyAgreement' && /^EC$/i.test(name) ? 'ECDH' : name);
    if (key) out.crypto(key, usage, line);
  };
  // Settings that follow, up to the next lookup: kpg.initialize(2048) or new ECGenParameterSpec("secp256r1").
  const settings = (): string => scan.after(hit).split('getInstance')[0] as string;

  switch (service) {
    case 'KeyPairGenerator': {
      const text = settings();
      const bits = /\binitialize\s*\(\s*(\d{3,5})\b|\bRSAKeyGenParameterSpec\s*\(\s*(\d{3,5})\b|\bsetKeySize\s*\(\s*(\d{3,5})\b/.exec(text);
      const curve = /\bECGenParameterSpec\s*\(\s*"([\w-]{1,40})"/.exec(text)?.[1];
      const size = bits?.[1] ?? bits?.[2] ?? bits?.[3];
      const key = jcaKey(name, { ...(size ? { bits: size } : {}), ...(curve ? { curve } : {}) });
      if (key) out.crypto(key, 'keygen', line);
      break;
    }
    case 'KeyAgreement':
      emitKey('key-exchange');
      break;
    case 'KeyFactory':
      emitKey('certificate');
      break;
    case 'KeyGenerator': {
      const bits = /\binit\s*\(\s*(\d{2,3})\b/.exec(settings())?.[1];
      const cipher = /^AES$/i.test(name) ? classifyCipher(`aes-${bits}`) : classifyCipher(name);
      if (cipher) out.crypto(cipher, 'cipher', line);
      break;
    }
    case 'Signature': {
      const [, hash, key] = /^([\w/-]{1,20})with(RSA|ECDSA|DSA)/i.exec(name) ?? [];
      const digest = hash ? classifyHash(hash) : null;
      if (digest && digest.algorithm !== 'SHA-2' && digest.algorithm !== 'SHA-3') out.crypto(digest, 'digest', line);
      const signature = key?.toUpperCase() === 'ECDSA' ? ec('ECDSA') : jcaKey(key ?? name);
      if (signature) out.crypto(signature, 'sign', line);
      break;
    }
    case 'MessageDigest': {
      const digest = classifyHash(name);
      if (digest) out.crypto(digest, 'digest', line);
      break;
    }
    case 'Mac':
      out.mac(classifyHash(name.replace(/^Hmac/i, '')), line);
      break;
    case 'Cipher':
      jcaCipher(name, scan, line);
      break;
    default: {
      const version = classifyTls(name);
      if (version) out.tls(version, 'only', line);
    }
  }
}
