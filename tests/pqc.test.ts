import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { classifyCipher, classifyHash, classifyTls } from '../src/engine/algorithms.js';
import { hits, scanText } from './helpers.js';

describe('Python', () => {
  it('finds key generation with cryptography and PyCryptodome', () => {
    const code = [
      'rsa.generate_private_key(public_exponent=65537,',
      '    key_size=3072)',
      'RSA.generate(1024)',
      'ec.generate_private_key(ec.SECP384R1())',
      'ECC.generate(curve="P-256")',
      'Ed25519PrivateKey.generate()',
      'X25519PrivateKey.generate()',
      'dsa.generate_private_key(key_size=2048)',
      'dh.generate_parameters(generator=2, key_size=2048)',
    ].join('\n');
    expect(hits('a.py', code)).toEqual([
      'pqc/rsa-keygen@1',
      'pqc/rsa-keygen@3',
      'pqc/ec-keygen@4',
      'pqc/ec-keygen@5',
      'pqc/eddsa@6',
      'pqc/ecdh@7',
      'pqc/dsa@8',
      'pqc/dh@9',
    ]);
    expect(scanText('a.py', code).assets.map((asset) => asset.name).slice(0, 4)).toEqual(['RSA-3072', 'RSA-1024', 'EC key P-384', 'EC key P-256']);
  });

  it('finds weak hashes, including aliases', () => {
    const code = 'import hashlib as h\nfrom hashlib import sha1 as fp\nh.md5(x)\nfp(x)\nhashlib.new("md5")\nhashes.SHA1()\nMD5.new()\nhashlib.sha256(x)';
    expect(hits('a.py', code)).toEqual(['pqc/md5@3', 'pqc/sha1@4', 'pqc/md5@5', 'pqc/sha1@6', 'pqc/md5@7']);
  });

  it('lowers the severity of digests marked as not for security', () => {
    expect(scanText('a.py', 'hashlib.md5(x, usedforsecurity=False)').findings[0]?.severity).toBe('LOW');
  });

  it('finds JWT algorithms and TLS versions', () => {
    const code = 'jwt.encode(p, k,\n  algorithm="RS256")\njwt.decode(t, k, algorithms=["ES256", "HS256"])\njwt.encode(p, k, "PS256")\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)\nctx.minimum_version = ssl.TLSVersion.TLSv1_3';
    expect(hits('a.py', code)).toEqual(['pqc/jwt-classical@2', 'pqc/jwt-classical@3', 'pqc/jwt-classical@4', 'pqc/tls-1.1@5']);
  });

  it('ignores comments and docstrings', () => {
    expect(hits('a.py', '"""\nhashlib.md5(x)\n"""\n# hashlib.md5(x)\ndef f():\n    \'\'\'RSA.generate(1024)\'\'\'\n    return "#", hashlib.sha256(b"")')).toEqual([]);
  });
});

describe('OpenSSL and Dockerfiles', () => {
  it('reports the right line after backslash continuations', () => {
    const docker = 'FROM alpine\nRUN openssl req -x509 \\\n    -newkey rsa:4096 \\\n    -sha1 -out c.pem\nRUN openssl dhparam 2048\n# RUN openssl genrsa 1024\nRUN ssh-keygen -t ed25519';
    expect(hits('Dockerfile', docker)).toEqual(['pqc/rsa-keygen@3', 'pqc/sha1@4', 'pqc/dh@5', 'pqc/eddsa@7']);
  });

  it('reads key types and sizes from commands', () => {
    const script = 'openssl genrsa -out k.pem 1024\nopenssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384\nopenssl ecparam -name secp256k1 -genkey\nopenssl genpkey -algorithm ML-KEM-768\nopenssl dgst -md5 f\nmd5sum f';
    const report = scanText('keys.sh', script);
    expect(report.assets.map((asset) => asset.name).sort()).toEqual(['EC key P-384', 'EC key secp256k1', 'MD5', 'MD5', 'ML-KEM-768', 'RSA-1024']);
    expect(report.findings.some((finding) => finding.subject === 'ML-KEM-768')).toBe(false);
  });
});

describe('server configuration', () => {
  it('reads Nginx directives that span lines', () => {
    const conf = 'server {\n  ssl_protocols SSLv3 TLSv1\n    TLSv1.1 TLSv1.2;\n  ssl_ciphers "HIGH:RC4-SHA:!aNULL:!MD5";\n  ssl_ecdh_curve secp384r1;\n}';
    expect(hits('nginx.conf', conf)).toEqual(['pqc/sslv3@2', 'pqc/tls-1.0@2', 'pqc/tls-1.1@3', 'pqc/tls-1.2@3', 'pqc/tls-weak-cipher@4', 'pqc/tls-classical-kex@5']);
    expect(scanText('nginx.conf', conf).findings.find((finding) => finding.ruleId === 'pqc/tls-weak-cipher')?.subject).toBe('RC4-SHA');
  });

  it('accepts a hybrid Nginx setup and rates TLS 1.2 next to 1.3 as low', () => {
    const report = scanText('nginx.conf', 'server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers HIGH:!aNULL:!MD5:!3DES;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}');
    expect(report.findings.map((finding) => [finding.ruleId, finding.severity])).toEqual([['pqc/tls-1.2', 'LOW']]);
    expect(report.assets.map((asset) => asset.name)).toContain('X25519MLKEM768');
  });

  it.each([
    ['apache.conf', 'SSLProtocol all -SSLv3 -TLSv1', []],
    ['apache.conf', 'SSLProtocol TLSv1.1 TLSv1.2', ['pqc/tls-1.1@1', 'pqc/tls-1.2@1']],
    ['haproxy.cfg', 'bind :443 ssl crt x.pem ssl-min-ver TLSv1.0', ['pqc/tls-1.0@1']],
    ['traefik.yml', 'minVersion: VersionTLS11', ['pqc/tls-1.1@1']],
    ['main.tf', 'min_tls_version = "TLS1_0"', ['pqc/tls-1.0@1']],
    ['values.yaml', 'protocols:\n  - TLSv1.1', ['pqc/tls-1.1@2']],
    ['notes.yaml', 'description: we removed TLSv1.1 last year', []],
    ['.env', 'JWT_ALGORITHM=RS256', ['pqc/jwt-classical@1']],
    ['cert.yaml', 'privateKey:\n  algorithm: ECDSA', ['pqc/ec-keygen@2']],
  ])('%s: %s', (file, content, expected) => {
    expect(hits(file, content)).toEqual(expected);
  });
});

describe('PEM files', () => {
  it('reads the algorithm from the key itself', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-384',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    expect(scanText('pub.pem', publicKey).findings[0]).toMatchObject({ ruleId: 'pqc/classical-certificate', subject: 'EC key P-384' });
    const secret = scanText('key.pem', privateKey);
    expect(secret.findings.map((finding) => finding.ruleId)).toEqual(['secret/private-key']);
    expect(secret.assets.map((asset) => asset.name)).toEqual(['EC key P-384']);
  });

  it('keeps + characters at line ends and undoes string concatenation', () => {
    // Keep generating until a base64 line starts or ends with +, which once broke parsing.
    let pem = '';
    while (!/^\+|\+$/m.test(pem)) {
      pem = generateKeyPairSync('rsa', { modulusLength: 1024, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } }).publicKey;
    }
    const concatenated = pem.trim().split('\n').map((line) => `  "${line}\\n"`).join(' +\n');
    expect(scanText('pub.pem', pem).assets[0]?.name).toBe('RSA-1024');
    expect(scanText('key.rb', concatenated).assets[0]?.name).toBe('RSA-1024');
  });
});

describe('scope', () => {
  it('does not guess at crypto in prose or unsupported languages', () => {
    expect(hits('README.md', 'Use RSA with RS256 and md5sum.')).toEqual([]);
    expect(hits('Program.cs', 'var h = MD5.Create();')).toEqual([]);
  });
});

describe('classifiers', () => {
  it('normalises names', () => {
    expect(classifyHash('RSA-SHA1')?.algorithm).toBe('SHA-1');
    expect(classifyHash('SHA3-256')?.algorithm).toBe('SHA-3');
    expect(classifyHash('sha512')?.name).toBe('SHA-512');
    expect(classifyCipher('aes-256-gcm')?.name).toBe('AES-256-GCM');
    expect(classifyCipher('des-ede3-cbc')?.algorithm).toBe('3DES');
    expect(classifyTls('TLSv1')).toBe('TLS 1.0');
    expect(classifyTls('TLSv1_2_method')).toBe('TLS 1.2');
    expect(classifyTls('TLS_method')).toBeNull();
  });
});
