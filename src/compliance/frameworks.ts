// The controls QrypSol can say something about. Titles of SOC 2 criteria are paraphrased, because AICPA owns the text.

export const FRAMEWORK_IDS = ['nist', 'soc2', 'iso27001', 'owasp'] as const;
export type FrameworkId = (typeof FRAMEWORK_IDS)[number];

export interface Control {
  id: string;
  title: string;
  /** What QrypSol looks at for this control. An audit covers more, so reports show it next to the result. */
  scope: string;
}

export interface Framework {
  name: string;
  version: string;
  /** Name and version as people write them. */
  label: string;
  organization: string;
  url: string;
  /** Prefix of the SARIF tags. */
  tag: string;
  controls: readonly Control[];
}

export const NIST_KEY_ESTABLISHMENT = 'Key establishment';
export const NIST_SIGNATURES = 'Digital signatures';
export const NIST_HASHES = 'Hash functions';
export const NIST_CIPHERS = 'Symmetric ciphers';
export const NIST_TLS = 'Transport security';

export const FRAMEWORKS: Record<FrameworkId, Framework> = {
  nist: {
    name: 'NIST IR 8547',
    version: 'October 2026',
    label: 'NIST IR 8547 (PQC transition)',
    organization: 'National Institute of Standards and Technology',
    url: 'https://csrc.nist.gov/pubs/ir/8547/final',
    tag: 'nist-ir-8547',
    // The report has no numbered controls. These are the algorithm groups of its transition tables.
    controls: [
      { id: NIST_KEY_ESTABLISHMENT, title: 'Move RSA, DH and ECDH to ML-KEM (FIPS 203)', scope: 'Key exchange, key transport and key generation in code, scripts and packages' },
      { id: NIST_SIGNATURES, title: 'Move RSA, ECDSA and EdDSA to ML-DSA or SLH-DSA (FIPS 204, 205)', scope: 'Signatures, tokens and certificates in code, scripts and packages' },
      { id: NIST_HASHES, title: 'Use hashes with 128 bits of security or more', scope: 'Hash functions in code, scripts and packages' },
      { id: NIST_CIPHERS, title: 'Use AES with 128-bit keys or longer', scope: 'Ciphers and modes in code, scripts and packages' },
      { id: NIST_TLS, title: 'Use TLS 1.3, which can exchange keys with ML-KEM', scope: 'TLS versions, cipher suites and groups in code and server settings' },
    ],
  },
  soc2: {
    name: 'SOC 2',
    version: '2017 criteria, 2022 points of focus',
    label: 'SOC 2 Trust Services Criteria',
    organization: 'AICPA',
    url: 'https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2',
    tag: 'soc2',
    controls: [
      { id: 'CC6.1', title: 'Restrict access to information assets', scope: 'Secrets in files, encryption algorithms and container privileges' },
      { id: 'CC6.6', title: 'Protect against threats from outside', scope: 'Injection, open network rules, CORS and TLS settings' },
      { id: 'CC6.7', title: 'Protect data while it moves', scope: 'TLS settings, certificate checks and key exchange' },
      { id: 'CC7.1', title: 'Detect vulnerabilities and risky configuration', scope: 'Cryptographic packages, download sources and container settings' },
    ],
  },
  iso27001: {
    name: 'ISO/IEC 27001',
    version: '2022',
    label: 'ISO/IEC 27001:2022 Annex A',
    organization: 'ISO and IEC',
    url: 'https://www.iso.org/standard/27001',
    tag: 'iso27001',
    controls: [
      { id: 'A.5.17', title: 'Authentication information', scope: 'Passwords, keys and tokens in files' },
      { id: 'A.5.21', title: 'Managing information security in the ICT supply chain', scope: 'Sources and versions of packages' },
      { id: 'A.8.2', title: 'Privileged access rights', scope: 'Containers with root or extra privileges' },
      { id: 'A.8.3', title: 'Information access restriction', scope: 'Storage and databases that anyone can reach' },
      { id: 'A.8.8', title: 'Management of technical vulnerabilities', scope: 'Known vulnerabilities in cryptographic packages' },
      { id: 'A.8.9', title: 'Configuration management', scope: 'CORS, containers and cloud resources' },
      { id: 'A.8.20', title: 'Networks security', scope: 'Network rules and exposed ports' },
      { id: 'A.8.21', title: 'Security of network services', scope: 'TLS versions, cipher suites and certificate checks' },
      { id: 'A.8.22', title: 'Segregation of networks', scope: 'Network rules and containers on the host network' },
      { id: 'A.8.24', title: 'Use of cryptography', scope: 'Algorithms, key sizes, TLS and encryption of storage' },
      { id: 'A.8.28', title: 'Secure coding', scope: 'Injection, unsafe HTML and secrets in code' },
    ],
  },
  owasp: {
    name: 'OWASP Top 10',
    version: '2021',
    label: 'OWASP Top 10:2021',
    organization: 'OWASP Foundation',
    url: 'https://owasp.org/Top10/2021/',
    tag: 'owasp-2021',
    controls: [
      { id: 'A01', title: 'Broken Access Control', scope: 'Public cloud resources and host access. Not the permission checks of the application' },
      { id: 'A02', title: 'Cryptographic Failures', scope: 'Algorithms, key sizes, TLS, private keys and encryption of storage' },
      { id: 'A03', title: 'Injection', scope: 'Shell commands, evaluated code and unsafe HTML. Not SQL' },
      { id: 'A04', title: 'Insecure Design', scope: 'Storage without encryption. The design needs a review by people' },
      { id: 'A05', title: 'Security Misconfiguration', scope: 'CORS, containers and cloud resources' },
      { id: 'A06', title: 'Vulnerable and Outdated Components', scope: 'Cryptographic packages only' },
      { id: 'A07', title: 'Identification and Authentication Failures', scope: 'Hardcoded credentials and disabled certificate checks' },
      { id: 'A08', title: 'Software and Data Integrity Failures', scope: 'Packages downloaded without encryption' },
      { id: 'A09', title: 'Security Logging and Monitoring Failures', scope: 'No rule covers logging' },
      { id: 'A10', title: 'Server-Side Request Forgery (SSRF)', scope: 'No rule covers outgoing requests' },
    ],
  },
};
