import type { CryptoAsset, CryptoLibrary, Ecosystem, RawFinding, Severity, SourceFile } from '../types.js';
import { NIST_DEADLINE } from '../rules/catalog.js';
import type { DEPS_RULES } from '../rules/deps-catalog.js';
import { SEVERITIES } from '../types.js';
import { ADVISORIES, type Advisory } from './advisories.js';
import { type Dependency, manifestKind, PIP_INDEX, readManifest } from './manifests.js';
import { type PackageInfo, PACKAGES } from './packages.js';
import { compareVersions, coverage, firstSafeVersion, parseVersion, type Version } from './versions.js';

export interface ManifestReport {
  file: SourceFile;
  findings: RawFinding[];
  assets: CryptoAsset[];
  libraries: CryptoLibrary[];
}

const PURL_TYPE: Record<Ecosystem, string> = { npm: 'npm', PyPI: 'pypi', Go: 'golang', 'crates.io': 'cargo' };
const MAX_ADVISORIES_SHOWN = 3;

const lookup = <T>(table: Readonly<Record<string, T>>, name: string): T | undefined => (Object.hasOwn(table, name) ? table[name] : undefined);

function packageUrl({ ecosystem, name, version }: Dependency): string {
  const path = name.split('/').map(encodeURIComponent).join('/');
  return `pkg:${PURL_TYPE[ecosystem]}/${path}${version ? `@${encodeURIComponent(ecosystem === 'Go' ? `v${version}` : version)}` : ''}`;
}

const worst = (severities: readonly Severity[]): Severity => SEVERITIES.find((severity) => severities.includes(severity)) ?? 'LOW';
const sentence = (text: string): string => (/[.!?…]$/.test(text) ? text : `${text}.`);

function describeAdvisories(advisories: readonly Advisory[]): string {
  const shown = advisories.slice(0, MAX_ADVISORIES_SHOWN).map(([id, severity, , summary]) => `${id} (${severity.toLowerCase()}): ${sentence(summary)}`);
  const rest = advisories.length - shown.length;
  return `${shown.join(' ')}${rest > 0 ? ` There ${rest === 1 ? 'is 1 more advisory' : `are ${rest} more advisories`} for it.` : ''}`;
}

const LOCKFILE_STEP: Record<Ecosystem, string> = {
  npm: 'Run npm install and the tests, then commit package-lock.json.',
  PyPI: 'Reinstall, run the tests, and commit the updated pins.',
  Go: 'Run go mod tidy and the tests, then commit go.mod and go.sum.',
  'crates.io': 'Run cargo update and the tests, then commit Cargo.lock.',
};

/** How to change a package that another package brought in. */
const transitiveSteps = (name: string, target: string): string[] => [
  `Run npm explain ${name} to see which of your dependencies needs it.`,
  `Upgrade that dependency to a release that ${target}.`,
  'If there is none, add an entry to "overrides" in package.json, or replace the dependency.',
];

class ManifestAudit implements ManifestReport {
  readonly findings: RawFinding[] = [];
  readonly assets: CryptoAsset[] = [];
  readonly libraries: CryptoLibrary[] = [];

  constructor(readonly file: SourceFile) {}

  /** `transitive`: another package brought it in, so it cannot be changed here directly. */
  add(dep: Dependency, transitive: boolean): void {
    const { ecosystem, name, spec, line } = dep;
    if (/^(?:git\+)?(?:http|git):\/\//i.test(spec) && !/^[a-z+]+:\/\/(?:[^@/]{0,500}@)?(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)/i.test(spec)) this.report('deps/insecure-source', dep, {});

    const info = lookup(PACKAGES[ecosystem], name);
    const rows = lookup(ADVISORIES[ecosystem] ?? {}, name) ?? [];
    if (!info || name === PIP_INDEX) return;
    const range = dep.range;
    const always = range ? rows.filter(([, , affected]) => coverage(affected, range) === 'all') : [];
    const status = info.since ? this.statusSince(info.since, dep) : info.status;

    this.libraries.push({
      name,
      ecosystem,
      ...(dep.version ? { version: dep.version } : {}),
      spec,
      status,
      algorithms: (info.algorithms ?? []).map((algorithm) => algorithm.name),
      advisories: always.map(([id]) => id),
      ...(info.use ? { use: info.use } : {}),
      purl: packageUrl(dep),
      file: this.file.path,
      line,
    });
    for (const algorithm of info.algorithms ?? []) {
      this.assets.push({ name: algorithm.name, algorithm: algorithm.algorithm, ...(algorithm.parameter ? { parameter: algorithm.parameter } : {}), usage: 'library', file: this.file.path, line });
    }

    this.reportStatus(dep, info, status, always, transitive);
    if (status !== 'unmaintained') this.reportVersion(dep, info, rows, always, transitive);
    const anyVersion = range ? !range.min && !range.max : spec === '' || /^[a-z][\w.-]*$/i.test(spec);
    if (anyVersion && status !== 'unmaintained') this.report('deps/unpinned', dep, {});
  }

  private statusSince(since: string, { range }: Dependency): 'review' | 'post-quantum' {
    const first = parseVersion(since);
    return first && range?.min && compareVersions(range.min, first) >= 0 ? 'post-quantum' : 'review';
  }

  private reportStatus(dep: Dependency, info: PackageInfo, status: PackageInfo['status'], always: readonly Advisory[], transitive: boolean): void {
    const { name } = dep;
    const use = info.use ?? '';
    const names = (info.algorithms ?? []).map((algorithm) => algorithm.name).join(' and ');
    const severity = transitive ? { severity: 'LOW' as const } : {};
    if (status === 'unmaintained') {
      this.report('deps/unmaintained', dep, {
        severity: worst(['HIGH', ...always.map(([, level]) => level)]),
        why: `${info.why ?? ''} New problems in ${name} stay open, and it will never support post-quantum algorithms.${always.length > 0 ? ` Known problems: ${describeAdvisories(always)}` : ''}`.trim(),
        fix: transitive
          ? transitiveSteps(name, 'no longer uses it')
          : [
              `Put every use of ${name} behind one internal module, so the rest of the code does not import it.`,
              `Move that module to ${use}.`,
              'Keep the code that reads old data until everything stored has been converted. Compare results of both libraries in a test.',
              `Remove ${name} from the manifest and the lockfile.`,
            ],
        replacement: use,
      });
    } else if (status === 'classical') {
      this.report('deps/quantum-vulnerable', dep, {
        ...severity,
        why: `${name} implements ${names}, which a large quantum computer breaks at every key size. ${NIST_DEADLINE}`,
        fix: transitive
          ? transitiveSteps(name, 'supports ML-DSA or ML-KEM')
          : [
              `Put every use of ${name} behind one internal module, so callers do not depend on the algorithm.`,
              `Add the post-quantum algorithm next to it: ${use}.`,
              'Run both together during the move. Use two signatures, or derive session keys from both shared secrets.',
              `Remove ${name} when nothing depends on the classical result any more.`,
            ],
        replacement: use,
      });
    } else if (status === 'broken') {
      this.report('deps/broken-algorithm', dep, {
        ...severity,
        why: `${name} implements ${names}, which is unsafe today, even without a quantum computer.`,
        fix: transitive
          ? transitiveSteps(name, 'no longer uses it')
          : [
              `Find every use of ${name}, and what the result protects: passwords, signatures, integrity or only a cache key.`,
              `Replace it with ${use}. For passwords, use Argon2id or scrypt.`,
              'Check stored values and column lengths, because the new values are longer.',
              `Remove ${name} from the manifest and the lockfile.`,
            ],
        replacement: use,
      });
    }
  }

  private reportVersion(dep: Dependency, info: PackageInfo, rows: readonly Advisory[], always: readonly Advisory[], transitive: boolean): void {
    const { name, range, ecosystem } = dep;
    if (!range?.min) return;
    const sometimes = always.length > 0 ? [] : rows.filter(([, , affected]) => coverage(affected, range) === 'some');
    const matches = always.length > 0 ? always : sometimes;
    if (matches.length === 0) return;
    const target = this.upgrade(rows, always, range.min);
    const steps = target
      ? transitive
        ? transitiveSteps(name, `uses ${name} ${target.version} or later`)
        : [
            sometimes.length > 0 ? `Raise the lowest allowed version of ${name} to ${target.version}.` : `Upgrade ${name} to ${target.version} or later.`,
            'Read the release notes for breaking changes between the two versions.',
            LOCKFILE_STEP[ecosystem],
          ]
      : [`There is no fixed version of ${name}. Move to ${info.use}.`, 'Until then, check whether the advisory applies to the functions you call.', LOCKFILE_STEP[ecosystem]];
    const open = target?.open ?? [];
    if (open.length > 0) steps.push(`${open.join(', ')} ${open.length === 1 ? 'has' : 'have'} no fix. Plan the move to ${info.use}.`);
    const isTarget = info.use !== undefined && /^[a-z]/.test(info.use);
    this.report('deps/vulnerable-version', dep, {
      severity: sometimes.length > 0 ? 'LOW' : worst(always.map(([, severity]) => severity)),
      why: `${sometimes.length > 0 ? `The range still allows versions of ${name} with known vulnerabilities. ` : ''}${describeAdvisories(matches)}`,
      fix: steps,
      replacement: target ? `${name} ${target.version} or later${isTarget ? `. Long term: ${info.use}` : ''}` : (info.use ?? ''),
    });
  }

  /** The lowest version without known problems, or without the ones that have a fix. */
  private upgrade(rows: readonly Advisory[], always: readonly Advisory[], from: Version): { version: string; open: string[] } | null {
    const affected = (advisories: readonly Advisory[]): string[] => advisories.map(([, , ranges]) => ranges);
    const clean = firstSafeVersion(affected(rows), from);
    if (clean) return { version: clean, open: [] };
    const open = always.filter((advisory) => !firstSafeVersion(affected([advisory]), from));
    const version = firstSafeVersion(affected(rows.filter((advisory) => firstSafeVersion(affected([advisory]), from))), from);
    return version && open.length < always.length ? { version, open: open.map(([id]) => id) } : null;
  }

  private report(ruleId: keyof typeof DEPS_RULES, dep: Dependency, { severity, ...text }: { severity?: Severity; why?: string; fix?: readonly string[]; replacement?: string }): void {
    // An address can hold a password, so only versions become part of the finding.
    const shown = dep.version ?? (dep.range || /^[\w.-]*$/.test(dep.spec) ? dep.spec : '');
    this.findings.push({
      ruleId,
      file: this.file.path,
      line: dep.line,
      subject: `${dep.name} ${shown.slice(0, 60)}`.trim(),
      ...(severity ? { severity } : {}),
      text,
    });
  }
}

const folderOf = (path: string): string => path.slice(0, Math.max(0, path.lastIndexOf('/')));

/** Finds the locked entry that Node.js would load for a package.json, from its own folder upwards. */
function resolveLocked(locks: ReadonlyMap<string, ReadonlyMap<string, Dependency>>, folder: string, name: string): Dependency | undefined {
  for (let root = folder; ; root = folderOf(root)) {
    const lock = locks.get(root);
    if (lock) {
      for (let inner = folder.slice(root === '' ? 0 : root.length + 1); ; inner = folderOf(inner)) {
        const entry = lock.get(`${inner ? `${inner}/` : ''}node_modules/${name}`);
        if (entry) return entry;
        if (inner === '') return undefined;
      }
    }
    if (root === '') return undefined;
  }
}

/** Audits manifests together, so package.json uses the versions from its lockfile and nothing is reported twice. */
export function auditDependencies(files: readonly SourceFile[]): ManifestReport[] {
  const locks = new Map<string, ReadonlyMap<string, Dependency>>();
  const read = files.map((file) => ({ file, kind: manifestKind(file.path), dependencies: readManifest(file) }));
  for (const { file, kind, dependencies } of read) {
    if (kind === 'package-lock') locks.set(folderOf(file.path), new Map(dependencies.map((dep) => [dep.installPath ?? dep.name, dep])));
  }

  const direct = new Set<string>();
  const reports = new Map<SourceFile, ManifestAudit>();
  for (const { file, kind, dependencies } of read) {
    if (kind === null || kind === 'package-lock') continue;
    const audit = new ManifestAudit(file);
    reports.set(file, audit);
    for (const dep of dependencies) {
      const locked = kind === 'package.json' ? resolveLocked(locks, folderOf(file.path), dep.name) : undefined;
      if (locked) direct.add(`${locked.name}@${locked.version}`);
      audit.add(locked?.version ? { ...dep, version: locked.version, range: locked.range } : dep, false);
    }
  }
  for (const { file, kind, dependencies } of read) {
    if (kind !== 'package-lock') continue;
    const audit = new ManifestAudit(file);
    reports.set(file, audit);
    const seen = new Set(direct);
    for (const dep of dependencies) {
      const id = `${dep.name}@${dep.version}`;
      if (!seen.has(id)) audit.add(dep, true);
      seen.add(id);
    }
  }
  return files.flatMap((file) => reports.get(file) ?? []);
}
