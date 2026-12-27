import type { RuleMeta } from './catalog.js';

/** `deps/` rules read dependency manifests. The audit replaces the general text here with text for each package. */
export const DEPS_RULES = {
  'deps/vulnerable-version': {
    title: 'Crypto dependency with a known vulnerability',
    category: 'security',
    severity: 'HIGH',
    why: 'Published advisories describe how to attack this version of the package.',
    fix: ['Upgrade to a version that the advisory lists as fixed.', 'Read the release notes for breaking changes, and run the tests.', 'Commit the lockfile, so every build uses the fixed version.'],
    cwe: 'CWE-1395',
  },
  'deps/unmaintained': {
    title: 'Crypto dependency that is no longer maintained',
    category: 'security',
    severity: 'HIGH',
    why: 'Nobody fixes security problems in this package any more, and it will never support post-quantum algorithms.',
    fix: ['Put every use of the package behind one internal module.', 'Move that module to a maintained library.', 'Remove the old package.'],
    cwe: 'CWE-1104',
  },
  'deps/quantum-vulnerable': {
    title: 'Dependency that only offers quantum-vulnerable crypto',
    category: 'quantum',
    severity: 'MEDIUM',
    why: "The package only implements algorithms that Shor's algorithm breaks.",
    fix: ['Put every use of the package behind one internal module.', 'Add an ML-DSA or ML-KEM implementation next to it.', 'Move callers over, then remove the old package.'],
    replacement: 'ML-DSA-65 (FIPS 204) or ML-KEM-768 (FIPS 203)',
    cwe: 'CWE-327',
  },
  'deps/broken-algorithm': {
    title: 'Dependency that exists for a broken algorithm',
    category: 'quantum',
    severity: 'MEDIUM',
    why: 'The package implements an algorithm that is already unsafe without a quantum computer.',
    fix: ['Find out what each caller uses it for.', 'Replace it with a current algorithm from the standard library.', 'Remove the package.'],
    replacement: 'SHA-256 for hashes, AES-256-GCM for encryption',
    cwe: 'CWE-327',
  },
  'deps/unpinned': {
    title: 'Crypto dependency without a version',
    category: 'security',
    severity: 'LOW',
    why: 'The next install takes whatever version is newest. A broken or hijacked release of a crypto package then reaches your build without a review.',
    fix: ['Set a version range that starts at the version you tested.', 'Commit a lockfile, or pin exact versions with hashes.', 'Let a bot such as Dependabot or Renovate propose updates.'],
    cwe: 'CWE-1357',
  },
  'deps/insecure-source': {
    title: 'Dependency fetched without encryption',
    category: 'security',
    severity: 'MEDIUM',
    why: 'The address uses plain HTTP or the git protocol. Anyone on the network path can replace the package, and its code then runs in your build.',
    fix: ['Change the address to https.', 'If the server has no HTTPS, publish the package in a registry that does.', 'Pin the package with a hash or a commit ID.'],
    cwe: 'CWE-494',
  },
} as const satisfies Record<string, RuleMeta>;
