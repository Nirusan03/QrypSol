import { NIST_CIPHERS, NIST_HASHES, NIST_KEY_ESTABLISHMENT, NIST_SIGNATURES, NIST_TLS } from './frameworks.js';

/** The terms of SP 800-131A. Deprecated means allowed, but at the risk of the data owner. */
export type TransitionStatus = 'acceptable' | 'deprecated' | 'disallowed';

export interface Transition {
  /** Where the status comes from. */
  document: string;
  status: TransitionStatus;
  /** Last year in which the algorithm is fully acceptable. */
  deprecatedAfter?: number;
  /** Last year in which the algorithm is allowed at all. */
  disallowedAfter?: number;
  /** Standards to move to. */
  targets: readonly string[];
  /** Algorithm groups of NIST IR 8547, as in `FRAMEWORKS.nist`. */
  controls: readonly string[];
}

const IR_8547 = 'NIST IR 8547';
const KEM = ['FIPS 203'] as const;
const SIGNATURE = ['FIPS 204', 'FIPS 205'] as const;
const AES = ['FIPS 197'] as const;
const HASH = ['FIPS 180-4'] as const;

type Rule = (subject: string) => Omit<Transition, 'status'> & { status?: TransitionStatus };

/** Tables 2 and 4: deprecated after 2030 and disallowed after 2035, at every key size. */
const vulnerable =
  (targets: readonly string[], ...controls: string[]): Rule =>
  (subject) =>
    isTooShort(subject)
      ? { document: 'NIST SP 800-131A', status: 'disallowed', targets, controls }
      : { document: IR_8547, deprecatedAfter: 2030, disallowedAfter: 2035, targets, controls };
const already =
  (document: string, targets: readonly string[], control: string, status: TransitionStatus = 'disallowed'): Rule =>
  () => ({ document, status, targets, controls: [control] });

/** RSA below 2048 bits has less than 112 bits of security, which NIST stopped allowing in 2013. */
const isTooShort = (subject: string): boolean => [...subject.matchAll(/\bRSA-(\d{3,5})\b/g)].some(([, bits]) => Number(bits) < 2048);

const LEGACY_TLS = already('NIST SP 800-52 Rev. 2', KEM, NIST_TLS);
const BOTH = [...KEM, ...SIGNATURE];

const RULES: Record<string, Rule> = {
  'pqc/ecdh': vulnerable(KEM, NIST_KEY_ESTABLISHMENT),
  'pqc/dh': vulnerable(KEM, NIST_KEY_ESTABLISHMENT),
  'pqc/rsa-encryption': vulnerable(KEM, NIST_KEY_ESTABLISHMENT),
  'pqc/classical-signature': vulnerable(SIGNATURE, NIST_SIGNATURES),
  'pqc/jwt-classical': vulnerable(SIGNATURE, NIST_SIGNATURES),
  'pqc/classical-certificate': vulnerable(SIGNATURE, NIST_SIGNATURES),
  'pqc/eddsa': vulnerable(SIGNATURE, NIST_SIGNATURES),
  'cert/quantum-vulnerable': vulnerable(SIGNATURE, NIST_SIGNATURES),
  // FIPS 186-5 dropped DSA in 2023. Only the verification of old signatures is still allowed.
  'pqc/dsa': already('FIPS 186-5', SIGNATURE, NIST_SIGNATURES),
  // A key or a package can serve either purpose, so both targets apply.
  'pqc/rsa-keygen': vulnerable(BOTH, NIST_KEY_ESTABLISHMENT, NIST_SIGNATURES),
  'pqc/ec-keygen': vulnerable(BOTH, NIST_KEY_ESTABLISHMENT, NIST_SIGNATURES),
  'pqc/classical-library': vulnerable(BOTH, NIST_KEY_ESTABLISHMENT, NIST_SIGNATURES),
  'deps/quantum-vulnerable': vulnerable(BOTH, NIST_KEY_ESTABLISHMENT, NIST_SIGNATURES),
  // Neither version offers ML-KEM without TLS 1.3, so the classical key exchange sets the dates.
  'pqc/tls-1.2': vulnerable(KEM, NIST_TLS),
  'pqc/tls-classical-kex': vulnerable(KEM, NIST_TLS),
  'pqc/sslv3': LEGACY_TLS,
  'pqc/tls-1.0': LEGACY_TLS,
  'pqc/tls-1.1': LEGACY_TLS,
  'pqc/tls-weak-cipher': LEGACY_TLS,
  'pqc/md5': already('FIPS 180-4', HASH, NIST_HASHES),
  // Table 8, footnote 4.
  'pqc/sha1': () => ({ document: IR_8547, status: 'deprecated', disallowedAfter: 2030, targets: HASH, controls: [NIST_HASHES] }),
  // Section 4.1.3: standards with 112 bits of security end in 2030. RIPEMD-160 was never a NIST standard.
  'pqc/weak-hash': (subject) =>
    /RIPEMD/i.test(subject) ? { document: 'FIPS 180-4', status: 'disallowed', targets: HASH, controls: [NIST_HASHES] } : { document: IR_8547, disallowedAfter: 2030, targets: HASH, controls: [NIST_HASHES] },
  'pqc/weak-cipher': already('NIST SP 800-131A', AES, NIST_CIPHERS),
  'pqc/ecb-mode': already('NIST SP 800-131A Rev. 3 (draft)', ['NIST SP 800-38D'], NIST_CIPHERS, 'deprecated'),
  'deps/broken-algorithm': (subject) =>
    /md[245]|sha|ripemd|hash/i.test(subject)
      ? { document: 'FIPS 180-4', status: 'disallowed', targets: HASH, controls: [NIST_HASHES] }
      : { document: 'NIST SP 800-131A', status: 'disallowed', targets: AES, controls: [NIST_CIPHERS] },
};

/** The rules that say something about a control of `FRAMEWORKS.nist`. */
export const nistRules = (control: string): string[] => Object.keys(RULES).filter((rule) => ['', 'md5', 'RIPEMD-160'].some((subject) => RULES[rule]?.(subject).controls.includes(control)));

/** What NIST says about the algorithm of a finding on the given day. Null when the finding is not about cryptography. */
export function transitionFor(ruleId: string, subject: string | undefined, now: Date): Transition | null {
  const rule = Object.hasOwn(RULES, ruleId) ? RULES[ruleId] : undefined;
  if (!rule) return null;
  const { status, ...transition } = rule(subject ?? '');
  const year = now.getUTCFullYear();
  const { deprecatedAfter = Infinity, disallowedAfter = Infinity } = transition;
  return { ...transition, status: year > disallowedAfter ? 'disallowed' : (status ?? (year > deprecatedAfter ? 'deprecated' : 'acceptable')) };
}

const TARGET_NAMES: Record<string, string> = {
  'FIPS 203': 'ML-KEM (FIPS 203)',
  'FIPS 204': 'ML-DSA (FIPS 204)',
  'FIPS 205': 'SLH-DSA (FIPS 205)',
  'FIPS 180-4': 'SHA-256 or longer (FIPS 180-4)',
  'FIPS 197': 'AES (FIPS 197)',
  'NIST SP 800-38D': 'AES-GCM (SP 800-38D)',
};

/** The targets with the names of their algorithms. */
export function describeTargets({ targets, controls }: Pick<Transition, 'targets' | 'controls'>): string[] {
  const names = targets.map((target) => TARGET_NAMES[target] ?? target);
  return controls.includes(NIST_TLS) ? [`TLS 1.3 with ${names.join(' or ')}`] : names;
}

/** `Disallowed now`, or the years that are still ahead. */
export function describeTransition({ status, deprecatedAfter, disallowedAfter }: Transition): string {
  if (status === 'disallowed') return 'Disallowed now';
  const dates = [status === 'deprecated' ? 'Deprecated now' : deprecatedAfter ? `Deprecated after ${deprecatedAfter}` : '', disallowedAfter ? `disallowed after ${disallowedAfter}` : ''].filter(Boolean).join(', ');
  return `${dates.charAt(0).toUpperCase()}${dates.slice(1)}`;
}
