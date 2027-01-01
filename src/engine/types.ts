import type { Posture } from '../compliance/posture.js';
import type { PolicySummary } from './policy/policy.js';
import type { RuleMeta } from './rules/catalog.js';
import type { IacFormat } from './rules/iac-catalog.js';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type Severity = (typeof SEVERITIES)[number];

export type Category = 'security' | 'quantum';

export type QuantumStatus = 'vulnerable' | 'weak' | 'quantum-safe';

/** A text file loaded from a directory or archive. `path` is relative and uses `/`. */
export interface SourceFile {
  path: string;
  content: string;
}

/** Lines of code around a finding. Detected secrets are already redacted. */
export interface Snippet {
  startLine: number;
  lines: string[];
  /** 1-based line number the finding points at. */
  highlight: number;
}

/** What a rule module reports before the catalog text and snippet are attached. */
export interface RawFinding {
  ruleId: string;
  file: string;
  line: number;
  /** Overrides the rule's default severity. */
  severity?: Severity;
  /** What was matched, e.g. `RSA-2048` or `RS256`. */
  subject?: string;
  /** Corrected code for this place. Infrastructure rules fill it in with names from the file. */
  example?: string;
  /** Replaces the rule's general text. Dependency rules fill it in for each package. */
  text?: { why?: string; fix?: readonly string[]; replacement?: string };
  /** Hash of an issued token, which is too random to guess. Tells two keys on otherwise equal lines apart. */
  mark?: string;
  /** The rule itself, when it comes from a rules file and not from the catalog. */
  meta?: RuleMeta;
}

export interface Finding {
  id: string;
  /** Stays the same when the line moves or is indented differently. Contains no code and no secret. */
  fingerprint: string;
  ruleId: string;
  title: string;
  category: Category;
  severity: Severity;
  file: string;
  line: number;
  subject?: string;
  why: string;
  fix: readonly string[];
  replacement?: string;
  cwe?: string;
  example?: string;
  snippet: Snippet;
  /** Set only when the user opts in with --ai-fix. */
  aiPatch?: AiPatch;
}

export interface AiPatch {
  explanation: string;
  diff: string;
  model: string;
}

/** One use of a cryptographic algorithm or protocol, safe or not. Feeds the CBOM. */
export interface CryptoAsset {
  /** Display name including parameters, e.g. `RSA-2048`. Assets are grouped by it. */
  name: string;
  algorithm: AlgorithmId;
  /** Key size, curve or parameter set, when known. */
  parameter?: string;
  usage: CryptoUsage;
  file: string;
  line: number;
}

export type CryptoUsage =
  | 'keygen'
  | 'sign'
  | 'encrypt'
  | 'key-exchange'
  | 'digest'
  | 'mac'
  | 'kdf'
  | 'cipher'
  | 'protocol'
  | 'certificate'
  | 'library';

export type AlgorithmId =
  | 'RSA'
  | 'RSA/ECDSA'
  | 'ECDSA'
  | 'ECDH'
  | 'EC'
  | 'DSA'
  | 'DH'
  | 'EdDSA'
  | 'XDH'
  | 'MD5'
  | 'SHA-1'
  | 'SHA-224'
  | 'RIPEMD-160'
  | 'SHA-2'
  | 'SHA-3'
  | 'HMAC'
  | 'PASSWORD-KDF'
  | 'DES'
  | '3DES'
  | 'RC4'
  | 'BLOWFISH'
  | 'AES'
  | 'AES-ECB'
  | 'AES-128'
  | 'AES-192'
  | 'AES-256'
  | 'CHACHA20'
  | 'ML-KEM'
  | 'ML-DSA'
  | 'SLH-DSA'
  | 'HYBRID-KEM'
  | 'TLS-LEGACY'
  | 'TLS-1.2'
  | 'TLS-1.3';

export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'crates.io';

/**
 * What a cryptographic dependency means for a migration. `classical` offers only quantum-vulnerable public-key
 * crypto, `broken` exists for an algorithm that is unsafe today, and `review` depends on how the code uses it.
 */
export type LibraryStatus = 'unmaintained' | 'broken' | 'classical' | 'review' | 'post-quantum';

/** A cryptographic package in a dependency manifest. Feeds the CBOM. */
export interface CryptoLibrary {
  name: string;
  ecosystem: Ecosystem;
  /** Set when the manifest or lockfile allows exactly one version. */
  version?: string;
  /** What the manifest says. */
  spec: string;
  status: LibraryStatus;
  /** Names of the algorithms this package exists to provide, as in `CryptoAsset.name`. */
  algorithms: string[];
  /** Known vulnerabilities in every version the manifest allows. */
  advisories: string[];
  /** What to use instead, or what to watch for. */
  use?: string;
  purl: string;
  file: string;
  line: number;
}

export interface RuleOutput {
  findings: RawFinding[];
  assets: CryptoAsset[];
}

export interface Score {
  score: number;
  grade: string;
}

export interface ScanCoverage {
  filesScanned: number;
  /** Dependency manifests and lockfiles among them. Not set by checks of a single file. */
  manifests?: number;
  skippedLarge: number;
  skippedBinary: number;
  /** Source files whose crypto usage QrypSol cannot analyse yet, by extension. */
  secretsOnly: Record<string, number>;
  /** JS/TS files the parser rejected. These fall back to line-based rules. */
  parseFailures: string[];
  /** Files and folders left out by the project's own settings. */
  excluded: number;
  /** Findings hidden by qrypsol-ignore comments. */
  suppressed: number;
  /** Rules turned off in .qrypsolrc.json. */
  disabledRules: string[];
  /** Set when a baseline was used: findings it hides, and entries that no longer occur. */
  baseline?: { known: number; fixed: number };
  /** Set when only the changes since this commit or branch were checked. */
  since?: string;
  /** Set when rules from a file were used. */
  policy?: PolicySummary;
}

export interface ScanResult {
  target: string;
  targetKind: 'directory' | 'archive' | 'file';
  scannedAt: string;
  durationMs: number;
  findings: Finding[];
  assets: CryptoAsset[];
  /** Cryptographic packages from dependency manifests. */
  libraries: CryptoLibrary[];
  scores: { security: Score; quantum: Score };
  coverage: ScanCoverage;
  /** Set when infrastructure files were audited too. These findings count for compliance, and not for the scores. */
  infrastructure?: InfrastructureReport;
  /** Set when the scan was asked to rate compliance controls. */
  compliance?: Posture;
}

export interface InfrastructureReport {
  findings: Finding[];
  /** Findings hidden by qrypsol-ignore comments. */
  suppressed: number;
  /** How many files of each format were checked. */
  formats: Partial<Record<IacFormat, number>>;
}
