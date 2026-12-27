import { classifyCipher, classifyHash, classifyKeyType, type CryptoMatch, ec, rsa } from '../algorithms.js';
import type { Ecosystem, LibraryStatus } from '../types.js';

export interface PackageInfo {
  status: LibraryStatus;
  /** The algorithms the package exists to provide. General toolkits leave this empty. */
  algorithms?: readonly CryptoMatch[];
  /** Why the status applies, when the general text for it says too little. */
  why?: string;
  /** Where to move, or what to watch for. */
  use?: string;
  /** First version with ML-KEM or ML-DSA. Older versions count as `review`. */
  since?: string;
}

const known = (match: CryptoMatch | null): readonly CryptoMatch[] => (match ? [match] : []);
const key = (type: string): readonly CryptoMatch[] => known(classifyKeyType(type));
const hash = (name: string): readonly CryptoMatch[] => known(classifyHash(name));
const cipher = (name: string): readonly CryptoMatch[] => known(classifyCipher(name));

const classical = (algorithms: readonly CryptoMatch[], use: string): PackageInfo => ({ status: 'classical', algorithms, use });
const broken = (algorithms: readonly CryptoMatch[], use: string): PackageInfo => ({ status: 'broken', algorithms, use });
const unmaintained = (why: string, use: string, algorithms: readonly CryptoMatch[] = []): PackageInfo => ({ status: 'unmaintained', why, use, algorithms });
const review = (use: string, since?: string): PackageInfo => ({ status: 'review', use, ...(since ? { since } : {}) });
const postQuantum = (algorithms: readonly CryptoMatch[] = []): PackageInfo => ({ status: 'post-quantum', algorithms });

const CURVE = known(ec('EC'));
const BITCOIN_CURVE = known(ec('EC', 'secp256k1'));
const RSA = known(rsa());

const NODE_SIGN = 'ML-DSA-65 from node:crypto (Node.js 24.7 or later) or @noble/post-quantum';
const NODE_KEM = 'ML-KEM-768 with X25519, from node:crypto (Node.js 24.7 or later) or @noble/post-quantum';
const NODE_BOTH = 'node:crypto (Node.js 24.7 or later) or @noble/post-quantum, with ML-DSA-65 for signatures and ML-KEM-768 for key exchange';
const NODE_HASH = "createHash('sha256') from node:crypto, or crypto.subtle.digest in browsers";
const JOSE = 'jose 6.1 or later, which supports ML-DSA signatures';
const PYTHON = 'cryptography 48 or later, which supports ML-DSA and ML-KEM';
const GO_SIGN = 'crypto/mldsa from the Go standard library (Go 1.27 or later)';
const RUST_SIGN = 'the ml-dsa crate, or aws-lc-rs';
const RUST_KEM = 'the ml-kem crate with X25519, or aws-lc-rs';
const RUST_HASH = 'the sha2 crate (SHA-256 or SHA-384)';

/** Cryptographic packages QrypSol knows. A package that is missing here is not reported. */
export const PACKAGES: Record<Ecosystem, Readonly<Record<string, PackageInfo>>> = {
  npm: {
    '@noble/curves': classical(CURVE, NODE_BOTH),
    '@noble/ed25519': classical(key('ed25519'), NODE_SIGN),
    '@noble/post-quantum': postQuantum(),
    '@noble/secp256k1': classical(BITCOIN_CURVE, NODE_SIGN),
    'bcrypt-nodejs': unmaintained('The npm package is deprecated, and its last release is from 2013.', 'argon2 or bcrypt'),
    'blueimp-md5': broken(hash('md5'), NODE_HASH),
    'browserify-sign': review('Update the package that brings it in. It signs with RSA, DSA and ECDSA only.'),
    'cipher-base': review('Update the package that brings it in.'),
    'create-ecdh': classical(CURVE, NODE_KEM),
    'crypto-js': unmaintained(
      'Its author has ended development, and the npm package is deprecated. Old versions use weak defaults for keys derived from passwords.',
      'WebCrypto (crypto.subtle) in browsers and node:crypto in Node.js, with AES-256-GCM and SHA-256',
    ),
    cryptico: unmaintained('Its last release is from 2013.', NODE_BOTH, RSA),
    'crystals-kyber-js': unmaintained('The npm package is deprecated.', 'mlkem or node:crypto (Node.js 24.7 or later)'),
    'des.js': broken(cipher('3des'), 'AES-256-GCM from node:crypto'),
    'diffie-hellman': classical(key('dh'), NODE_KEM),
    ecdsa: classical(known(ec('ECDSA')), NODE_SIGN),
    eccrypto: classical(BITCOIN_CURVE, NODE_KEM),
    eciesjs: classical(BITCOIN_CURVE, NODE_KEM),
    ed25519: classical(key('ed25519'), NODE_SIGN),
    elliptic: classical(CURVE, NODE_BOTH),
    'express-jwt': review('It verifies tokens with jsonwebtoken. Plan for ML-DSA tokens, and use HS256 inside one service.'),
    hawk: review('HTTPS with short-lived tokens. The Hawk scheme itself gets security fixes only.'),
    jose: { ...review('Version 6.1 or later, which supports ML-DSA signatures.'), since: '6.1.0' },
    'js-md5': broken(hash('md5'), NODE_HASH),
    'js-sha1': broken(hash('sha1'), NODE_HASH),
    jsonwebtoken: review(JOSE),
    jsrsasign: unmaintained('The npm package is deprecated, because it is no longer maintained.', `${JOSE}, or node:crypto`, RSA),
    jws: review(JOSE),
    'jwt-simple': unmaintained('The npm package is deprecated. Its author asks users to migrate.', JOSE),
    keypair: classical(RSA, "generateKeyPair from node:crypto, with 'ml-dsa-65' or 'ml-kem-768' on Node.js 24.7 or later"),
    'libsodium-wrappers': review('Its public-key functions use X25519 and Ed25519. Combine them with ML-KEM-768 for data that has to stay secret.'),
    md5: broken(hash('md5'), NODE_HASH),
    'md5.js': broken(hash('md5'), NODE_HASH),
    mlkem: postQuantum(key('ml-kem-768')),
    'node-forge': classical(RSA, 'node:crypto for keys, signatures and hashes'),
    'node-jose': review(JOSE),
    'node-rsa': classical(RSA, NODE_BOTH),
    openpgp: review('OpenPGP keys are RSA or elliptic-curve. Follow the post-quantum work in OpenPGP before you encrypt long-lived data.'),
    pbkdf2: review('pbkdf2 from node:crypto. For new passwords, use Argon2id or scrypt.'),
    ripemd160: broken(hash('ripemd160'), NODE_HASH),
    secp256k1: classical(BITCOIN_CURVE, NODE_SIGN),
    'sha.js': review('createHash from node:crypto'),
    sha1: broken(hash('sha1'), NODE_HASH),
    sjcl: review('WebCrypto (crypto.subtle)'),
    ssh2: review('Offer the mlkem768x25519-sha256 key exchange, which needs Node.js 24.7 or later.'),
    sshpk: review('It reads and signs with classical SSH keys only.'),
    tweetnacl: classical([...key('x25519'), ...key('ed25519')], NODE_BOTH),
    ursa: unmaintained('Its last release is from 2016 and does not build on current Node.js versions.', NODE_BOTH, RSA),
    'ursa-optional': unmaintained('Its last release is from 2020.', NODE_BOTH, RSA),
    'xml-crypto': review('XML signatures with RSA or ECDSA. Keep the algorithm in configuration, so it can change.'),
  },
  PyPI: {
    authlib: review('joserfc, by the same authors, for JOSE. Keep the token algorithm in configuration.'),
    cryptography: { ...review('Version 48 or later, which supports ML-DSA and ML-KEM.'), since: '48.0.0' },
    ecdsa: classical(known(ec('ECDSA')), PYTHON),
    eciespy: classical(BITCOIN_CURVE, PYTHON),
    ed25519: classical(key('ed25519'), PYTHON),
    fastecdsa: classical(known(ec('ECDSA')), PYTHON),
    jwcrypto: review('Keep the token algorithm in configuration, so it can move to ML-DSA.'),
    'liboqs-python': postQuantum(),
    m2crypto: review(PYTHON),
    paramiko: { ...review('Version 5.1 or later with cryptography 48, which offers the mlkem768x25519-sha256 key exchange.'), since: '5.1.0' },
    passlib: review('Argon2id for new passwords.'),
    pqcrypto: postQuantum(),
    pycrypto: unmaintained('Its last release is from 2014, and its known vulnerabilities will not be fixed.', `${PYTHON}. pycryptodome keeps the same Crypto module names, which makes it the quickest first step`),
    pycryptodome: { ...review('Version 4.2 or later, which supports ML-DSA and ML-KEM.'), since: '4.2.0' },
    pycryptodomex: { ...review('Version 4.2 or later, which supports ML-DSA and ML-KEM.'), since: '4.2.0' },
    pyjwt: review('Pin the accepted algorithms in every decode call, and keep the signing algorithm in configuration.'),
    pynacl: review('Its public-key functions use X25519 and Ed25519. Combine them with ML-KEM-768 for data that has to stay secret.'),
    pyopenssl: review(PYTHON),
    pysha3: unmaintained('Its last release is from 2017, and a memory flaw in it will not be fixed.', "hashlib.sha3_256 from the Python standard library"),
    'python-jose': review('joserfc or PyJWT'),
    'python-jwt': review('joserfc or PyJWT'),
    rsa: classical(RSA, PYTHON),
    'tlslite-ng': review('The ssl module of the Python standard library'),
  },
  Go: {
    'filippo.io/mlkem768': postQuantum(key('ml-kem-768')),
    'github.com/btcsuite/btcd/btcec/v2': classical(BITCOIN_CURVE, GO_SIGN),
    'github.com/cloudflare/circl': postQuantum(),
    'github.com/decred/dcrd/dcrec/secp256k1/v4': classical(BITCOIN_CURVE, GO_SIGN),
    'github.com/dgrijalva/jwt-go': unmaintained('The repository is archived, and its known vulnerability will not be fixed.', 'github.com/golang-jwt/jwt/v5, which supports ML-DSA on Go 1.27 or later'),
    'github.com/go-jose/go-jose/v3': review('github.com/go-jose/go-jose/v4'),
    'github.com/go-jose/go-jose/v4': review('Keep the token algorithm in configuration, so it can move to ML-DSA.'),
    'github.com/golang-jwt/jwt': unmaintained('This is the old import path. Fixes go to version 5 only.', 'github.com/golang-jwt/jwt/v5, which supports ML-DSA on Go 1.27 or later'),
    'github.com/golang-jwt/jwt/v4': review('github.com/golang-jwt/jwt/v5, which supports ML-DSA on Go 1.27 or later'),
    'github.com/golang-jwt/jwt/v5': review('Build with Go 1.27 or later to sign with ML-DSA.'),
    'github.com/lestrrat-go/jwx': review('Keep the token algorithm in configuration, so it can move to ML-DSA.'),
    'github.com/lestrrat-go/jwx/v2': review('Keep the token algorithm in configuration, so it can move to ML-DSA.'),
    'github.com/open-quantum-safe/liboqs-go': postQuantum(),
    'github.com/square/go-jose': unmaintained('The project moved to github.com/go-jose/go-jose, and this path gets no fixes.', 'github.com/go-jose/go-jose/v4'),
    'golang.org/x/crypto': review('The standard library where it has the same package. For key exchange, use crypto/mlkem (Go 1.24 or later).'),
    'gopkg.in/square/go-jose.v2': unmaintained('The project moved to github.com/go-jose/go-jose, and this path gets no fixes.', 'github.com/go-jose/go-jose/v4'),
  },
  'crates.io': {
    'aws-lc-rs': review('It offers ML-KEM and ML-DSA next to the classical algorithms.'),
    'curve25519-dalek': classical(key('x25519'), RUST_KEM),
    des: broken(cipher('3des'), 'the aes-gcm crate (AES-256-GCM)'),
    dsa: classical(key('dsa'), RUST_SIGN),
    ecdsa: classical(known(ec('ECDSA')), RUST_SIGN),
    'ed25519-dalek': classical(key('ed25519'), RUST_SIGN),
    jsonwebtoken: review('Keep the token algorithm in configuration, so it can move to ML-DSA.'),
    k256: classical(BITCOIN_CURVE, RUST_SIGN),
    'libcrux-ml-kem': postQuantum(key('ml-kem-768')),
    libsecp256k1: unmaintained('RustSec lists it as unmaintained (RUSTSEC-2025-0161).', 'the k256 or secp256k1 crate', BITCOIN_CURVE),
    'md-5': broken(hash('md5'), RUST_HASH),
    md5: broken(hash('md5'), RUST_HASH),
    'ml-dsa': postQuantum(key('ml-dsa-65')),
    'ml-kem': postQuantum(key('ml-kem-768')),
    openssl: { ...review('Version 0.10.79 or later, built with OpenSSL 3.5, which supports ML-DSA and ML-KEM keys.'), since: '0.10.79' },
    oqs: postQuantum(),
    orion: review('Keep algorithms in configuration, so they can change.'),
    p256: classical(known(ec('EC', 'P-256')), RUST_SIGN),
    p384: classical(known(ec('EC', 'P-384')), RUST_SIGN),
    p521: classical(known(ec('EC', 'P-521')), RUST_SIGN),
    pqc_kyber: unmaintained('RustSec lists it as unmaintained (RUSTSEC-2026-0289). It implements a draft of ML-KEM and leaks key material through timing.', 'the ml-kem crate'),
    'pqcrypto-dilithium': unmaintained('RustSec lists it as replaced (RUSTSEC-2024-0380). It implements a draft of ML-DSA.', 'the ml-dsa crate'),
    'pqcrypto-kyber': unmaintained('RustSec lists it as replaced (RUSTSEC-2024-0381). It implements a draft of ML-KEM.', 'the ml-kem crate'),
    'pqcrypto-mldsa': unmaintained('RustSec lists it as unmaintained (RUSTSEC-2026-0166), because the project it wraps is being archived.', 'the ml-dsa crate'),
    'pqcrypto-mlkem': unmaintained('RustSec lists it as unmaintained (RUSTSEC-2026-0161), because the project it wraps is being archived.', 'the ml-kem crate'),
    rc4: broken(cipher('rc4'), 'the aes-gcm crate (AES-256-GCM)'),
    ring: review('aws-lc-rs, which has the same API and adds ML-KEM'),
    rsa: classical(RSA, RUST_SIGN),
    'rust-crypto': unmaintained('RustSec lists it as unmaintained (RUSTSEC-2016-0005), and its last release is from 2016.', 'the RustCrypto crates (aes-gcm, sha2, hmac) or aws-lc-rs'),
    rustls: review('Use the aws-lc-rs provider, which offers X25519MLKEM768.'),
    secp256k1: classical(BITCOIN_CURVE, RUST_SIGN),
    'sha-1': broken(hash('sha1'), RUST_HASH),
    sha1: broken(hash('sha1'), RUST_HASH),
    'slh-dsa': postQuantum(key('slh-dsa')),
    sodiumoxide: unmaintained('RustSec lists it as deprecated (RUSTSEC-2021-0137).', 'the RustCrypto crates (crypto_box, chacha20poly1305) or aws-lc-rs'),
    'x25519-dalek': classical(key('x25519'), RUST_KEM),
  },
};
