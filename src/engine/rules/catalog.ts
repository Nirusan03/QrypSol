import type { Category, Severity } from '../types.js';
import { AGENT_RULES } from './agent-catalog.js';
import { CERT_RULES } from './cert-catalog.js';
import { DEPS_RULES } from './deps-catalog.js';
import { IAC_RULES } from './iac-catalog.js';
import { NIST_DEADLINE } from './nist-deadline.js';

export { NIST_DEADLINE } from './nist-deadline.js';

export interface RuleMeta {
  title: string;
  category: Category;
  severity: Severity;
  why: string;
  fix: readonly string[];
  replacement?: string;
  cwe?: string;
}

const HARVEST =
  'Traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"), so key exchange is the most urgent part of a migration.';
const FORGE =
  "Shor's algorithm recovers the private key from the public key, which lets an attacker forge signatures.";

const SIGNATURE_REPLACEMENT = 'ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots';
const KEM_REPLACEMENT = 'ML-KEM-768 (FIPS 203) in a hybrid with X25519';
const TLS_REPLACEMENT = 'TLS 1.3 + X25519MLKEM768 (RFC 10024)';
const HASH_REPLACEMENT = 'SHA-256 or SHA-384';

const rotate = (where: string): readonly string[] => [
  `Revoke this credential now in ${where} and issue a new one. Deleting it from the code is not enough, because it stays in git history.`,
  'Load the new value from an environment variable or a secret manager, and fail at startup if it is missing.',
  'Make sure the file that holds real values is listed in .gitignore. Keep only placeholder names in example files.',
  'Check the provider logs for use of the old credential that you do not recognise.',
];

const secret = (title: string, provider: string, impact: string, severity: Severity = 'CRITICAL'): RuleMeta => ({
  title,
  category: 'security',
  severity,
  why: `${impact} Anyone who can read this file, its git history or a published build can use it.`,
  fix: rotate(provider),
  cwe: 'CWE-798',
});

const signatureFix = [
  'List every service that verifies these signatures. They need to accept the new algorithm before the signer switches.',
  'Put the algorithm behind one configurable signing module, so it can be changed without touching callers.',
  'Issue ML-DSA-65 signatures next to the classical ones (dual signing). Require both once every verifier supports ML-DSA.',
  'Drop the classical signature when no verifier depends on it any more.',
] as const;

const kemFix = [
  'Move this key agreement behind one module that returns a shared secret, so callers do not know the algorithm.',
  'Run X25519 and ML-KEM-768 together, and derive the session key from both shared secrets with HKDF-SHA-256. The result stays safe while either one holds.',
  'Version the wire format, so old and new peers can interoperate during the rollout.',
  'If this protects traffic between services, prefer TLS 1.3 with X25519MLKEM768 over custom key agreement.',
] as const;

const hashFix = (algorithm: string): readonly string[] => [
  'Find out what the digest is used for: integrity, signatures, passwords or a cache key.',
  `Replace ${algorithm} with SHA-256, or SHA-384 where you need NIST category 4. Check stored values and column lengths, because digests get longer.`,
  'For passwords, use Argon2id or scrypt instead of any plain hash, and rehash each user at next login.',
  'If digests are persisted, store the algorithm name next to the value and migrate gradually.',
];

export const RULES = {
  // ---------------------------------------------------------------- secrets
  'secret/openai-key': secret('OpenAI API key in source', 'the OpenAI dashboard', 'This key can spend on your OpenAI account and read its data.'),
  'secret/anthropic-key': secret('Anthropic API key in source', 'the Claude Console', 'This key can spend on your Anthropic organization.'),
  'secret/aws-access-key-id': secret(
    'AWS access key ID in source',
    'AWS IAM',
    'The key ID is half of an AWS credential and identifies the account. The secret half is often nearby.',
    'HIGH',
  ),
  'secret/aws-secret-key': secret('AWS secret access key in source', 'AWS IAM', 'This key grants everything its IAM user is allowed to do.'),
  'secret/stripe-live-key': secret('Stripe live key in source', 'the Stripe dashboard', 'This key can move real money and read customer data.'),
  'secret/stripe-test-key': secret(
    'Stripe test key in source',
    'the Stripe dashboard',
    'Test keys cannot move money, but they expose test data and show that keys are being committed.',
    'MEDIUM',
  ),
  'secret/github-token': secret('GitHub token in source', 'GitHub developer settings', 'This token can act as its owner on every repository it covers.'),
  'secret/supabase-service-role': secret(
    'Supabase service_role key in source',
    'the Supabase project settings',
    'The service_role key bypasses row level security and has full access to the database.',
  ),
  'secret/slack-token': secret('Slack token in source', 'the Slack app settings', 'This token can read or post messages in the workspace.', 'HIGH'),
  'secret/slack-webhook': secret('Slack webhook URL in source', 'the Slack app settings', 'Anyone with this URL can post to the channel.', 'MEDIUM'),
  'secret/generic': secret(
    'Hardcoded high-entropy secret',
    'the system that issued it',
    'A random-looking value is assigned to a name that suggests a credential.',
    'HIGH',
  ),
  'secret/private-key': {
    title: 'Private key in source',
    category: 'security',
    severity: 'CRITICAL',
    why: 'Anyone who can read this file can impersonate the key owner, sign as them, or decrypt data sent to them.',
    fix: [
      'Treat the key as compromised. Generate a new pair and revoke or replace certificates issued for the old one.',
      'Store the new private key in a secret manager, KMS or HSM, and mount it at runtime.',
      'Remove the file from the repository and its history, then add *.pem and *.key to .gitignore.',
      'Plan the replacement for a post-quantum algorithm, because this key type is also quantum-vulnerable.',
    ],
    cwe: 'CWE-321',
  },

  // ---------------------------------------------------- dangerous web patterns
  'web/dangerous-html': {
    title: 'dangerouslySetInnerHTML bypasses React escaping',
    category: 'security',
    severity: 'HIGH',
    why: 'React inserts this string as raw HTML. If any part of it comes from a user, it becomes cross-site scripting.',
    fix: [
      'Render the value as normal JSX children if it does not need to be HTML.',
      'If it must be HTML, sanitize it with DOMPurify immediately before rendering, using a strict allowlist.',
      'Add a Content-Security-Policy without unsafe-inline as a second layer.',
    ],
    cwe: 'CWE-79',
  },
  'web/eval': {
    title: 'eval() runs a string as code',
    category: 'security',
    severity: 'HIGH',
    why: 'If an attacker can influence the string, they can run code with the full rights of this process.',
    fix: [
      'Replace eval with the operation you need: JSON.parse or ast.literal_eval for data, or a lookup table for dynamic dispatch.',
      'For user-written expressions, use a parser with a fixed grammar.',
    ],
    cwe: 'CWE-95',
  },
  'web/command-injection': {
    title: 'Shell command built from variables',
    category: 'security',
    severity: 'CRITICAL',
    why: 'exec passes the whole string to a shell, so characters such as ; or $( ) in a variable run extra commands.',
    fix: [
      'Use execFile or spawn with an argument array, which does not start a shell.',
      'Check each argument against an allowlist, and put -- before user-supplied paths so they cannot be read as flags.',
    ],
    cwe: 'CWE-78',
  },
  'web/cors-wildcard': {
    title: 'CORS allows every origin',
    category: 'security',
    severity: 'MEDIUM',
    why: 'Any website can read responses from this endpoint in a visitor’s browser.',
    fix: [
      'Replace * with an explicit list of trusted origins, loaded from configuration.',
      'Never reflect the Origin header together with credentials.',
      'If the endpoint is a public, unauthenticated API, keep * and add a comment that says so.',
    ],
    cwe: 'CWE-942',
  },

  'web/tls-verify-disabled': {
    title: 'TLS certificate checks are turned off',
    category: 'security',
    severity: 'HIGH',
    why: 'The client accepts any certificate, so anyone on the network path can pose as the server, read the traffic and change it. TLS then protects nothing.',
    fix: [
      'Remove the setting. Certificate checks are on by default.',
      'For a private CA, add its root certificate to the trust store of this client instead of accepting every certificate.',
      'For local development, issue a trusted local certificate with a tool such as mkcert.',
    ],
    cwe: 'CWE-295',
  },

  // ------------------------------------------------- quantum-vulnerable crypto
  'pqc/rsa-keygen': {
    title: 'RSA key generation',
    category: 'quantum',
    severity: 'HIGH',
    why: `Shor's algorithm factors RSA keys of any practical size. ${NIST_DEADLINE}`,
    fix: [
      'Decide what the key does. Signing moves to ML-DSA-65, and key transport moves to ML-KEM-768.',
      'Do not only raise the key size. RSA-4096 falls to the same attack.',
      'Put key generation behind one module, so the algorithm becomes configuration.',
      'Run the post-quantum algorithm next to RSA until every consumer supports it, then retire RSA.',
    ],
    replacement: 'ML-DSA-65 (FIPS 204) for signing, ML-KEM-768 (FIPS 203) for key transport',
    cwe: 'CWE-327',
  },
  'pqc/rsa-encryption': {
    title: 'RSA encryption or key transport',
    category: 'quantum',
    severity: 'HIGH',
    why: `${HARVEST} ${NIST_DEADLINE}`,
    fix: kemFix,
    replacement: KEM_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/ec-keygen': {
    title: 'Elliptic-curve key generation',
    category: 'quantum',
    severity: 'HIGH',
    why: `Shor's algorithm solves the elliptic-curve discrete logarithm, and needs fewer qubits than for RSA. ${NIST_DEADLINE}`,
    fix: [
      'Decide whether the key signs (ECDSA) or agrees on secrets (ECDH).',
      'For signing, plan a dual-signature rollout with ML-DSA-65.',
      'For key agreement, combine it with ML-KEM-768 in a hybrid instead of removing it straight away.',
      'Put key generation behind one module, so the algorithm becomes configuration.',
    ],
    replacement: 'ML-DSA-65 (FIPS 204) for signing, ML-KEM-768 (FIPS 203) for key agreement',
    cwe: 'CWE-327',
  },
  'pqc/ecdh': {
    title: 'Elliptic-curve key agreement (ECDH, X25519, X448)',
    category: 'quantum',
    severity: 'HIGH',
    why: `${HARVEST} ${NIST_DEADLINE}`,
    fix: kemFix,
    replacement: KEM_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/dh': {
    title: 'Finite-field Diffie-Hellman',
    category: 'quantum',
    severity: 'HIGH',
    why: `${HARVEST} ${NIST_DEADLINE}`,
    fix: kemFix,
    replacement: KEM_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/dsa': {
    title: 'DSA keys or signatures',
    category: 'quantum',
    severity: 'HIGH',
    why: 'FIPS 186-5 already withdrew DSA for new signatures, and it is quantum-vulnerable as well.',
    fix: [
      'Stop creating DSA signatures now. Move to Ed25519 or ECDSA P-256 if you need a classical step in between.',
      ...signatureFix.slice(0, 3),
    ],
    replacement: SIGNATURE_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/eddsa': {
    title: 'Ed25519 or Ed448 signing key',
    category: 'quantum',
    severity: 'MEDIUM',
    why: `EdDSA is a strong classical choice, but it is still an elliptic-curve scheme. ${FORGE} ${NIST_DEADLINE}`,
    fix: signatureFix,
    replacement: SIGNATURE_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/classical-signature': {
    title: 'Classical digital signature (RSA or ECDSA)',
    category: 'quantum',
    severity: 'MEDIUM',
    why: `${FORGE} ${NIST_DEADLINE}`,
    fix: signatureFix,
    replacement: SIGNATURE_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/jwt-classical': {
    title: 'JWT signed with a classical algorithm',
    category: 'quantum',
    severity: 'MEDIUM',
    why: `${FORGE} A forged token means a forged identity. ${NIST_DEADLINE}`,
    fix: [
      'Keep token lifetimes short, publish keys through JWKS, and select keys by kid, so algorithms can be rotated.',
      'Pin the accepted algorithms in every verifier. Never trust the alg header alone.',
      'If the same service issues and verifies the token, HS256 with a 256-bit random key is quantum-resistant today.',
      'If other parties verify it, plan for alg ML-DSA-65 (RFC 9964). Check header size limits first, because one signature is 3,309 bytes.',
    ],
    replacement: 'ML-DSA-65 (FIPS 204, RFC 9964), or HS256 when issuer and verifier are the same service',
    cwe: 'CWE-327',
  },
  'pqc/classical-certificate': {
    title: 'Certificate or public key uses a classical algorithm',
    category: 'quantum',
    severity: 'MEDIUM',
    why: `${FORGE} ${NIST_DEADLINE}`,
    fix: [
      'Record who issued it, when it expires and which systems trust it.',
      'Automate renewal and shorten lifetimes, so the algorithm can be swapped at the next rotation.',
      'Ask your CA about ML-DSA certificates. For private PKI, test an ML-DSA-65 chain with OpenSSL 3.5 or later.',
    ],
    replacement: SIGNATURE_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/classical-library': {
    title: 'Library that only provides classical public-key crypto',
    category: 'quantum',
    severity: 'MEDIUM',
    why: `Everything this library signs or agrees on is quantum-vulnerable. ${NIST_DEADLINE}`,
    fix: [
      'Wrap the library in one internal module, so the rest of the code does not import it directly.',
      'Add an ML-KEM or ML-DSA implementation next to it: node:crypto on Node 24.7 or later, or @noble/post-quantum.',
      'Move callers to a hybrid of both, then remove this dependency.',
    ],
    replacement: 'ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204)',
    cwe: 'CWE-327',
  },

  // ---------------------------------------------------- weak hashes and ciphers
  'pqc/md5': {
    title: 'MD5 hash',
    category: 'quantum',
    severity: 'HIGH',
    why: 'MD5 collisions take seconds on a laptop. It is unsafe for signatures, integrity checks and passwords.',
    fix: hashFix('MD5'),
    replacement: HASH_REPLACEMENT,
    cwe: 'CWE-328',
  },
  'pqc/sha1': {
    title: 'SHA-1 hash',
    category: 'quantum',
    severity: 'MEDIUM',
    why: 'SHA-1 collisions are practical. NIST disallows it in validated cryptographic modules after 2030.',
    fix: hashFix('SHA-1'),
    replacement: HASH_REPLACEMENT,
    cwe: 'CWE-328',
  },
  'pqc/weak-hash': {
    title: 'Hash with less than 128-bit collision resistance',
    category: 'quantum',
    severity: 'LOW',
    why: 'This hash gives at most 112 bits of collision resistance, which is below the lowest NIST post-quantum category.',
    fix: hashFix('it'),
    replacement: HASH_REPLACEMENT,
    cwe: 'CWE-328',
  },
  'pqc/weak-cipher': {
    title: 'Broken or legacy cipher (DES, 3DES, RC4, Blowfish)',
    category: 'quantum',
    severity: 'HIGH',
    why: 'These ciphers have practical attacks today because of short keys, 64-bit blocks or biased output.',
    fix: [
      'Encrypt new data with AES-256-GCM, using a fresh random 96-bit nonce for every message.',
      'Prefix ciphertexts with a version byte. Decrypt old data with the old cipher and re-encrypt it when it is next written.',
      'Remove the legacy cipher once no old ciphertext is left.',
    ],
    replacement: 'AES-256-GCM',
    cwe: 'CWE-327',
  },
  'pqc/ecb-mode': {
    title: 'AES in ECB mode',
    category: 'quantum',
    severity: 'HIGH',
    why: 'ECB encrypts equal blocks to equal output, so patterns in the data stay visible. It also does not detect tampering. In Java, Cipher.getInstance("AES") means ECB.',
    fix: [
      'Encrypt new data with AES-256-GCM, using a fresh random 96-bit nonce for every message.',
      'Prefix ciphertexts with a version byte. Decrypt old data in ECB mode and re-encrypt it when it is next written.',
      'Remove the ECB code once no old ciphertext is left.',
    ],
    replacement: 'AES-256-GCM',
    cwe: 'CWE-327',
  },

  // ------------------------------------------------------------------ transport
  'pqc/sslv3': {
    title: 'SSLv2 or SSLv3 enabled',
    category: 'quantum',
    severity: 'CRITICAL',
    why: 'SSLv2 and SSLv3 are broken (DROWN, POODLE), and an attacker on the network can decrypt sessions.',
    fix: [
      'Remove SSLv2 and SSLv3 from the protocol list.',
      'Enable TLS 1.3, and keep TLS 1.2 only while you still have clients that need it.',
    ],
    replacement: TLS_REPLACEMENT,
    cwe: 'CWE-326',
  },
  'pqc/tls-1.0': {
    title: 'TLS 1.0 enabled',
    category: 'quantum',
    severity: 'HIGH',
    why: 'RFC 8996 deprecated TLS 1.0. It relies on MD5 and SHA-1 and cannot negotiate post-quantum key exchange.',
    fix: [
      'Remove TLS 1.0 from the protocol list, or raise the minimum version.',
      'Check access logs for clients that still use it, and upgrade them.',
      'Enable TLS 1.3 with the X25519MLKEM768 group.',
    ],
    replacement: TLS_REPLACEMENT,
    cwe: 'CWE-326',
  },
  'pqc/tls-1.1': {
    title: 'TLS 1.1 enabled',
    category: 'quantum',
    severity: 'HIGH',
    why: 'RFC 8996 deprecated TLS 1.1. It relies on SHA-1 and cannot negotiate post-quantum key exchange.',
    fix: [
      'Remove TLS 1.1 from the protocol list, or raise the minimum version.',
      'Check access logs for clients that still use it, and upgrade them.',
      'Enable TLS 1.3 with the X25519MLKEM768 group.',
    ],
    replacement: TLS_REPLACEMENT,
    cwe: 'CWE-326',
  },
  'pqc/tls-1.2': {
    title: 'TLS 1.2 allowed',
    category: 'quantum',
    severity: 'MEDIUM',
    why: 'TLS 1.2 is not broken, but hybrid post-quantum key exchange exists only for TLS 1.3. Sessions that use 1.2 can be recorded now and decrypted later.',
    fix: [
      'Enable TLS 1.3 on the server and in every client you control.',
      'Offer X25519MLKEM768 as the first key-exchange group. This needs OpenSSL 3.5 or later, where it is on by default.',
      'Measure how much traffic still uses TLS 1.2, then make 1.3 the minimum.',
    ],
    replacement: TLS_REPLACEMENT,
    cwe: 'CWE-327',
  },
  'pqc/tls-weak-cipher': {
    title: 'Weak TLS cipher suite allowed',
    category: 'quantum',
    severity: 'HIGH',
    why: 'The cipher list accepts suites based on RC4, DES, 3DES, MD5, export keys or no authentication.',
    fix: [
      'Replace the list with ECDHE suites that use AES-GCM or ChaCha20-Poly1305.',
      'Exclude the legacy families explicitly with !aNULL:!MD5:!RC4:!3DES.',
      'Enable TLS 1.3, which removed every weak suite.',
    ],
    replacement: 'TLS_AES_256_GCM_SHA384 with TLS 1.3',
    cwe: 'CWE-326',
  },
  'pqc/tls-classical-kex': {
    title: 'TLS key exchange is pinned to classical groups',
    category: 'quantum',
    severity: 'MEDIUM',
    why: 'Listing only classical curves stops the server from negotiating hybrid post-quantum key exchange, even when its TLS library supports it.',
    fix: [
      'Upgrade the TLS library to OpenSSL 3.5 or later. Older versions reject the new group name and the server will not start.',
      'Put X25519MLKEM768 first and keep a classical fallback, for example: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;',
      'Or remove the setting, and use the library defaults.',
    ],
    replacement: TLS_REPLACEMENT,
    cwe: 'CWE-327',
  },
  // ----------------------------------------------------------- dependencies
  ...DEPS_RULES,

  // --------------------------------------------------------- infrastructure
  ...IAC_RULES,

  // ----------------------------------------------------------------- agents
  ...AGENT_RULES,

  // ------------------------------------------------------- keys, certificates
  ...CERT_RULES,
} as const satisfies Record<string, RuleMeta>;

export type RuleId = keyof typeof RULES;

export function ruleMeta(id: string): RuleMeta {
  const meta = (RULES as Record<string, RuleMeta>)[id];
  if (!meta) throw new Error(`Unknown rule: ${id}`);
  return meta;
}

/** Things that `qrypsol fix` can add although no scan reports them. They can be turned off like a rule. */
export const FIX_ONLY_RULES = ['web/missing-headers'] as const;
