import type { RuleMeta } from './catalog.js';
import { NIST_DEADLINE } from './nist-deadline.js';

/** `cert/` rules run in `qrypsol certs`. */
export const CERT_RULES = {
  'cert/quantum-vulnerable': {
    title: 'Key or certificate that a quantum computer breaks',
    category: 'quantum',
    severity: 'MEDIUM',
    why: `It uses RSA or an elliptic curve. A large quantum computer finds the private key from the public one. ${NIST_DEADLINE}`,
    fix: [
      'Write down where this key is used and who trusts it. Long-lived roots and firmware keys come first, because they are the hardest to replace.',
      'Shorten the life of certificates and automate their renewal, so that a new algorithm only needs a new setting.',
      'Test ML-DSA certificates in a private PKI now. Public certificate authorities will follow.',
      'For key exchange, turn on X25519MLKEM768 in TLS 1.3. It works with the certificates you have today.',
    ],
    replacement: 'ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures',
    cwe: 'CWE-327',
  },
  'cert/weak-key': {
    title: 'Key that is too short for today',
    category: 'security',
    severity: 'CRITICAL',
    why: 'The key can be broken with ordinary computers. Whoever does can pose as the owner, and can read what was encrypted for this key.',
    fix: ['Create a new key: RSA with 3072 bits, or ECDSA with P-256.', 'Replace every certificate and every authorized_keys entry that uses the old one.', 'Revoke the old certificate, because its key can no longer be trusted.'],
    cwe: 'CWE-326',
  },
  'cert/broken-signature': {
    title: 'Certificate signed with a broken hash',
    category: 'security',
    severity: 'HIGH',
    why: 'MD5 and SHA-1 allow two different texts with the same hash. An attacker can use that to get a second certificate with the same valid signature, as has been done in practice. Browsers refuse such certificates.',
    fix: ['Ask the issuer for a new certificate that is signed with SHA-256 or better.', 'If you run the certificate authority yourself, change its default hash first, for example default_md = sha256 in OpenSSL.'],
    replacement: 'SHA-256 or SHA-384',
    cwe: 'CWE-328',
  },
  'cert/expired': {
    title: 'Certificate has expired',
    category: 'security',
    severity: 'HIGH',
    why: 'Browsers and programs refuse the connection. People then learn to click a warning away, or somebody turns the check off, and that is worse than the expired certificate.',
    fix: ['Renew the certificate and install it everywhere it is used.', 'Automate the renewal, for example with ACME and Certbot, Caddy or cert-manager.', 'If nothing uses it any more, delete the file.'],
    cwe: 'CWE-298',
  },
  'cert/expiring': {
    title: 'Certificate expires within 30 days',
    category: 'security',
    severity: 'MEDIUM',
    why: 'After that day, browsers and programs refuse the connection.',
    fix: ['Renew the certificate now, while there is time to test it.', 'Automate the renewal, so that nobody has to remember the date.'],
    cwe: 'CWE-298',
  },
} as const satisfies Record<string, RuleMeta>;

export type CertRuleId = keyof typeof CERT_RULES;
