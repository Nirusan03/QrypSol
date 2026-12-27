import { describe, expect, it } from 'vitest';
import { hits, scanText } from './helpers.js';

/** `rule (subject)` for every finding. */
const found = (path: string, content: string): string[] =>
  scanText(path, content)
    .findings.sort((a, b) => a.line - b.line)
    .map(({ ruleId, subject }) => `${ruleId}${subject ? ` (${subject})` : ''}`);
const php = (code: string): string => `<?php\n${code}\n`;

describe('Go', () => {
  it.each([
    ['rsa.GenerateKey(rand.Reader, 1024)', 'pqc/rsa-keygen (RSA-1024)'],
    ['ecdsa.GenerateKey(elliptic.P256(), rand.Reader)', 'pqc/ec-keygen (ECDSA P-256)'],
    ['md5.Sum(data)', 'pqc/md5 (MD5)'],
    ['sha1.New()', 'pqc/sha1 (SHA-1)'],
    ['tls.Config{MinVersion: tls.VersionTLS10}', 'pqc/tls-1.0 (TLS 1.0)'],
    ['tls.Config{MinVersion: tls.VersionTLS11}', 'pqc/tls-1.1 (TLS 1.1)'],
    ['tls.Config{MinVersion: tls.VersionTLS12}', 'pqc/tls-1.2 (TLS 1.2)'],
    ['tls.Config{InsecureSkipVerify: true}', 'web/tls-verify-disabled (InsecureSkipVerify)'],
    ['tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}', 'pqc/tls-classical-kex (P-256)'],
  ])('%s', (code, expected) => {
    expect(found('main.go', `package main\n\nvar x = ${code}\n`)).toEqual([expected]);
  });

  it('counts an import whose calls it does not know', () => {
    expect(found('main.go', 'package main\n\nimport "crypto/elliptic"\n\nvar c = elliptic.P256()\n')).toEqual(['pqc/classical-library (EC key)']);
  });

  it('follows renamed imports and curves in variables', () => {
    expect(hits('main.go', 'package main\nimport digest "crypto/md5"\nvar a = digest.New()\n')).toEqual(['pqc/md5@3']);
    expect(found('main.go', 'curve := elliptic.P384()\nkey, err := ecdsa.GenerateKey(curve, rand.Reader)\n')).toEqual(['pqc/ec-keygen (ECDSA P-384)']);
  });

  it('accepts current algorithms and settings', () => {
    const code = 'a, _ := mlkem.GenerateKey768()\nb := sha256.New()\nc := tls.Config{MinVersion: tls.VersionTLS13}\nd := tls.Config{InsecureSkipVerify: false}\ne := hmac.New(sha256.New, key)\n';
    expect(hits('main.go', code)).toEqual([]);
    expect(scanText('main.go', code).assets.map(({ name }) => name)).toEqual(expect.arrayContaining(['ML-KEM-768', 'SHA-256', 'TLS 1.3']));
  });

  it('rates an old hash inside an HMAC lower, and reports it once', () => {
    expect(scanText('main.go', 'mac := hmac.New(sha1.New, key)\n').findings).toMatchObject([{ ruleId: 'pqc/sha1', subject: 'HMAC-SHA-1', severity: 'LOW' }]);
  });

  it('ignores comments and strings', () => {
    expect(hits('main.go', '// md5.New()\n/* rsa.GenerateKey(r, 1024) */\nvar a = "sha1.New()"\nvar b = `\ntls.VersionTLS10\n`\n')).toEqual([]);
  });
});

describe('Java', () => {
  it.each([
    ['KeyPairGenerator.getInstance("RSA")', 'pqc/rsa-keygen (RSA)'],
    ['KeyPairGenerator.getInstance("EC")', 'pqc/ec-keygen (EC key)'],
    ['KeyPairGenerator.getInstance("DSA")', 'pqc/dsa (DSA)'],
    ['MessageDigest.getInstance("MD5")', 'pqc/md5 (MD5)'],
    ['MessageDigest.getInstance("SHA-1")', 'pqc/sha1 (SHA-1)'],
    ['SSLContext.getInstance("TLSv1")', 'pqc/tls-1.0 (TLS 1.0)'],
    ['SSLContext.getInstance("TLSv1.1")', 'pqc/tls-1.1 (TLS 1.1)'],
    ['SSLContext.getInstance("TLSv1.2")', 'pqc/tls-1.2 (TLS 1.2)'],
    ['Cipher.getInstance("DES")', 'pqc/weak-cipher (DES)'],
    ['Cipher.getInstance("AES/ECB/PKCS5Padding")', 'pqc/ecb-mode (AES-ECB)'],
    ['Cipher.getInstance("AES")', 'pqc/ecb-mode (AES-ECB)'],
  ])('%s', (code, expected) => {
    expect(found('A.java', `class A { Object x = ${code}; }`)).toEqual([expected]);
  });

  it('finds the key size and curve set in a later call', () => {
    expect(found('A.java', 'var g = KeyPairGenerator.getInstance("RSA");\ng.initialize(1024);\n')).toEqual(['pqc/rsa-keygen (RSA-1024)']);
    expect(found('A.java', 'var g = KeyPairGenerator.getInstance("EC");\ng.initialize(new ECGenParameterSpec("secp384r1"));\n')).toEqual(['pqc/ec-keygen (EC key P-384)']);
  });

  it('resolves constants', () => {
    expect(found('A.java', 'static final String HASH = "MD5";\nvar d = MessageDigest.getInstance(HASH);\n')).toEqual(['pqc/md5 (MD5)']);
  });

  it('accepts current algorithms, and ignores comments and strings', () => {
    expect(hits('A.java', 'MessageDigest.getInstance("SHA-256");\nCipher.getInstance("AES/GCM/NoPadding");\nSSLContext.getInstance("TLSv1.3");\nSSLContext.getInstance("TLS");\n')).toEqual([]);
    expect(hits('A.java', '// MessageDigest.getInstance("MD5")\n/* Cipher.getInstance("DES") */\nString s = "MessageDigest.getInstance(\\"MD5\\")";\nString t = """\n  Cipher.getInstance("DES")\n  """;\n')).toEqual([]);
  });
});

describe('Kotlin', () => {
  it('finds the same problems as in Java', () => {
    const code = 'val a = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }\nval b = MessageDigest.getInstance("SHA-1")\nval c = SSLContext.getInstance("TLSv1.1")\nval d = Cipher.getInstance("AES/ECB/NoPadding")\n';
    expect(found('A.kt', code)).toEqual(['pqc/rsa-keygen (RSA-1024)', 'pqc/sha1 (SHA-1)', 'pqc/tls-1.1 (TLS 1.1)', 'pqc/ecb-mode (AES-ECB)']);
    expect(found('build.gradle.kts', 'val b = MessageDigest.getInstance("MD5")\n')).toEqual(['pqc/md5 (MD5)']);
  });

  it('reads code inside string templates, but not raw strings or nested comments', () => {
    expect(hits('A.kt', 'val a = "id-${MessageDigest.getInstance("MD5")}"\n')).toEqual(['pqc/md5@1']);
    expect(hits('A.kt', 'val a = """Cipher.getInstance("DES")"""\n/* a /* b */ MessageDigest.getInstance("MD5") */\n')).toEqual([]);
  });
});

describe('Rust', () => {
  it.each([
    ['rsa::RsaPrivateKey::new(&mut rng, 1024)', 'pqc/rsa-keygen (RSA-1024)'],
    ['md5::compute(data)', 'pqc/md5 (MD5)'],
    ['sha1::Sha1::new()', 'pqc/sha1 (SHA-1)'],
    ['&ring::signature::ECDSA_P256_SHA256_ASN1', 'pqc/classical-signature (ECDSA P-256)'],
    ['b.min_protocol_version(Some(native_tls::Protocol::Tlsv10))', 'pqc/tls-1.0 (TLS 1.0)'],
    ['b.min_protocol_version(Some(Protocol::Tlsv11))', 'pqc/tls-1.1 (TLS 1.1)'],
    ['b.min_protocol_version(Some(Protocol::Tlsv12))', 'pqc/tls-1.2 (TLS 1.2)'],
    ['b.danger_accept_invalid_certs(true)', 'web/tls-verify-disabled (danger_accept_invalid_certs)'],
  ])('%s', (code, expected) => {
    expect(found('a.rs', `fn f() { let x = ${code}; }`)).toEqual([expected]);
  });

  it('treats TLS 1.2 as the newest version as worse than as the oldest', () => {
    expect(scanText('a.rs', 'b.max_protocol_version(Some(Protocol::Tlsv12))').findings[0]?.severity).toBe('MEDIUM');
    expect(scanText('a.rs', 'b.min_protocol_version(Some(Protocol::Tlsv12))').findings[0]?.severity).toBe('LOW');
  });

  it('is not confused by lifetimes, raw strings and nested comments', () => {
    expect(hits('a.rs', "// md5::compute(x)\n/* a /* b */ rsa::RsaPrivateKey::new(r, 512) */\nlet a = r#\"md5::compute(\"x\")\"#;\nlet q = '\"'; let b: &'static str = \"sha1::Sha1::new()\";\n")).toEqual([]);
    expect(hits('a.rs', "fn f<'a>(x: &'a [u8]) -> md5::Digest { md5::compute(x) }")).toEqual(['pqc/md5@1']);
  });
});

describe('PHP', () => {
  it.each([
    ['$a = md5($x);', 'pqc/md5 (MD5)'],
    ['$a = sha1($x);', 'pqc/sha1 (SHA-1)'],
    ["$a = hash('md5', $x);", 'pqc/md5 (MD5)'],
    ["$a = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);", 'pqc/rsa-keygen (RSA-1024)'],
    ["$a = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);", 'pqc/ec-keygen (EC key P-256)'],
    ['curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);', 'web/tls-verify-disabled (CURLOPT_SSL_VERIFYPEER)'],
  ])('%s', (code, expected) => {
    expect(found('a.php', php(code))).toEqual([expected]);
  });

  it('reads options from a variable', () => {
    expect(found('a.php', php("$options = ['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA];\n$key = openssl_pkey_new($options);"))).toEqual(['pqc/rsa-keygen (RSA-1024)']);
  });

  it('ignores HTML, comments, strings and methods with the same name', () => {
    expect(hits('a.php', '<p>md5($x)</p>\n<?php\n// md5($x)\n# sha1($x)\n$s = "md5(1)";\n$h = <<<EOT\nsha1(2)\nEOT;\nfunction md5($a) {}\n$this->md5($a);\n')).toEqual([]);
  });
});

describe('Ruby', () => {
  it.each([
    ['OpenSSL::PKey::RSA.new(1024)', 'pqc/rsa-keygen (RSA-1024)'],
    ['Digest::MD5.hexdigest(data)', 'pqc/md5 (MD5)'],
    ['Digest::SHA1.new', 'pqc/sha1 (SHA-1)'],
    ['"#{Digest::MD5.hexdigest(data)}.csv"', 'pqc/md5 (MD5)'],
    ["OpenSSL::Cipher.new('aes-256-ecb')", 'pqc/ecb-mode (AES-256-ECB)'],
    ['http.verify_mode = OpenSSL::SSL::VERIFY_NONE', 'web/tls-verify-disabled (VERIFY_NONE)'],
  ])('%s', (code, expected) => {
    expect(found('a.rb', `x = ${code}\n`)).toEqual([expected]);
  });

  it('ignores comments, plain strings, heredocs, =begin blocks and comparisons', () => {
    expect(hits('a.rb', "# Digest::MD5\na = 'Digest::MD5.hexdigest(x)'\n=begin\nDigest::SHA1.new\n=end\nb = <<~TXT\n  OpenSSL::PKey::RSA.new(1024)\nTXT\nwarn if mode == OpenSSL::SSL::VERIFY_NONE\n")).toEqual([]);
  });
});

describe('certificate checks in JavaScript and Python', () => {
  it.each([
    ['a.ts', 'https.request({ rejectUnauthorized: false });'],
    ['a.js', "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';"],
    ['a.js', "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;"],
    ['a.py', 'requests.get(url, verify=False)'],
    ['a.py', 'context.verify_mode = ssl.CERT_NONE'],
    ['a.py', 'context = ssl._create_unverified_context()'],
    ['a.py', 'httpx.Client(\n  headers=headers(),\n  verify=False)'.replaceAll('\n', ' ')],
    ['a.py', 'session.verify = False'],
    ['.env', 'NODE_TLS_REJECT_UNAUTHORIZED=0'],
    ['Dockerfile', 'ENV NODE_TLS_REJECT_UNAUTHORIZED 0'],
    ['broken.js', 'const = { rejectUnauthorized: false }'],
  ])('%s: %s', (path, code) => {
    expect(hits(path, code)).toEqual(['web/tls-verify-disabled@1']);
  });

  it('accepts checks that are on, and unrelated names', () => {
    expect(hits('a.ts', "https.request({ rejectUnauthorized: true });\nconst { rejectUnauthorized = false } = options;\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';")).toEqual([]);
    expect(hits('a.py', '# verify=False\nrequests.get(url, verify=True)\nif context.verify_mode == ssl.CERT_NONE: pass\njwt.decode(token, verify=False)\nshould_verify=False\n')).toEqual([]);
  });
});
