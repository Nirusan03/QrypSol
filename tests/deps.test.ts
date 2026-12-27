import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { visitJson, visitToml } from '../src/engine/deps/entries.js';
import { readManifest } from '../src/engine/deps/manifests.js';
import { compareVersions, containsVersion, parseRange, parseVersion } from '../src/engine/deps/versions.js';
import { auditDependencies } from '../src/engine/deps/audit.js';
import { ADVISORIES } from '../src/engine/deps/advisories.js';
import { PACKAGES } from '../src/engine/deps/packages.js';
import { ruleMeta } from '../src/engine/rules/catalog.js';
import type { Finding, SourceFile } from '../src/engine/types.js';
import { scan, type ScanRun } from '../src/engine/index.js';
import { MAX_FILE_BYTES } from '../src/engine/walker.js';
import { compareFindings } from '../src/engine/scorer.js';
import { buildCbom } from '../src/reporters/cbom.js';
import { buildHtml } from '../src/reporters/html.js';
import { buildPlan } from '../src/reporters/markdown.js';
import { CLI, FIXTURE, scanText } from './helpers.js';

const entries = (visit: typeof visitJson, text: string): string[] => {
  const found: string[] = [];
  visit(text, (path, value, offset) => found.push(`${path.join('/')}=${value}@${text.slice(0, offset).split('\n').length}`));
  return found;
};
const deps = (path: string, content: string): string[] =>
  readManifest({ path, content }).map((dep) => `${dep.name} ${dep.spec}${dep.version ? ` =${dep.version}` : ''}@${dep.line}`);
const audit = (...files: SourceFile[]): string[] =>
  auditDependencies(files).flatMap(({ file, findings }) =>
    findings.map((finding) => `${finding.ruleId} ${finding.severity ?? ruleMeta(finding.ruleId).severity} ${finding.subject} ${file.path}:${finding.line}`),
  );
const file = (path: string, content: string): SourceFile => ({ path, content });
const npm = (dependencies: Record<string, string>): SourceFile => file('package.json', JSON.stringify({ dependencies }, null, 2));
const only = (findings: readonly Finding[], ruleId: string): Finding => {
  const match = findings.filter((finding) => finding.ruleId === ruleId);
  expect(match).toHaveLength(1);
  return match[0] as Finding;
};

describe('reading JSON and TOML with positions', () => {
  it('reports the path and line of every string', () => {
    const text = '{\n  "name": "x\\u0041\\"y",\n  "a": { "b": [1, true, null, "c"],\n "d": -1.5e3 },\n  "e": "f"\n}';
    expect(entries(visitJson, text)).toEqual(['name=xA"y@2', 'a/b/3=c@3', 'e=f@5']);
  });

  it('stops at broken JSON and keeps what came before', () => {
    expect(entries(visitJson, '{"a": "b", "c": oops, "d": "e"}')).toEqual(['a=b@1']);
    expect(entries(visitJson, '{"a": "b", "c": "unterminated')).toEqual(['a=b@1']);
    expect(entries(visitJson, '')).toEqual([]);
  });

  it('survives extreme nesting', () => {
    expect(entries(visitJson, '['.repeat(200_000))).toEqual([]);
    expect(entries(visitToml, `a = ${'['.repeat(200_000)}`)).toEqual([]);
  });

  it('reads TOML tables, dotted keys, arrays and inline tables', () => {
    const text = [
      '# comment = "no"',
      'title = "a # b" # tail',
      '[dependencies]',
      "rsa = '0.9'",
      'openssl = { version = "0.10.55", features = ["vendored"] }',
      '"quoted.key" = "1"',
      '[target.\'cfg(unix)\'.dependencies.nix]',
      'version = "0.27"',
      '[[bin]]',
      'name = "x"',
      'list = [',
      '  "one", # first',
      '  "two",',
      ']',
      'multi = """',
      'line "quoted"',
      '"""',
      'after.dotted = "yes"',
      'on = true',
      'last = "end"',
    ].join('\n');
    expect(entries(visitToml, text)).toEqual([
      'title=a # b@2',
      'dependencies/rsa=0.9@4',
      'dependencies/openssl/version=0.10.55@5',
      'dependencies/openssl/features/0=vendored@5',
      'dependencies/quoted.key=1@6',
      'target/cfg(unix)/dependencies/nix/version=0.27@8',
      'bin/name=x@10',
      'bin/list/0=one@12',
      'bin/list/1=two@13',
      'bin/multi=line "quoted"\n@15',
      'bin/after/dotted=yes@18',
      'bin/last=end@20',
    ]);
  });

  it('continues after a line that is not valid TOML', () => {
    expect(entries(visitToml, 'a = "1"\n???\nb = "2"\nc =\nd = "4"')).toEqual(['a=1@1', 'b=2@3', 'd=4@5']);
  });
});

describe('versions', () => {
  it.each([
    ['1.2.3', '1.2.10'],
    ['1.2', '1.2.1'],
    ['1.0.0-rc.4', '1.0.0-rc.5'],
    ['1.0.0-rc.5', '1.0.0'],
    ['0.1.0-rc.2', '0.1.0-rc.10'],
    ['2.0.0a1', '2.0.0'],
    ['1.7.1', '1.7.1.post3'],
    ['0.0.0-20200124225646-8b5121be2f68', '0.0.0-20200220183623-bac4c82f6975'],
    ['0.0.0-20231218163308-9d2ee975ef9f', '0.17.0'],
    ['99999999999999999998.0.0', '99999999999999999999.0.0'],
  ])('orders %s before %s', (low, high) => {
    const [a, b] = [parseVersion(low), parseVersion(high)];
    expect(compareVersions(a as never, b as never)).toBeLessThan(0);
    expect(compareVersions(b as never, a as never)).toBeGreaterThan(0);
  });

  it('treats missing parts as zero and ignores build metadata', () => {
    expect(compareVersions(parseVersion('1.2') as never, parseVersion('v1.2.0+incompatible') as never)).toBe(0);
    expect(parseVersion('latest')).toBeNull();
  });

  it.each([
    ['npm', '8.5.1', '8.5.1', '8.5.1', true],
    ['npm', '^8.5.1', '8.5.1', '9', false],
    ['npm', '^0.2.3', '0.2.3', '0.3', false],
    ['npm', '^0.0.3', '0.0.3', '0.0.4', false],
    ['npm', '~1.2.3', '1.2.3', '1.3', false],
    ['npm', '~1', '1', '2', false],
    ['npm', '4', '4', '5', false],
    ['npm', '4.1.x', '4.1', '4.2', false],
    ['npm', '>=3.1 <5', '3.1', '5', false],
    ['npm', '^3.0.0 || ^4.0.0', '3.0.0', '5', false],
    ['npm', '*', null, null, false],
    ['npm', '', null, null, false],
    ['cargo', '0.9', '0.9', '0.10', false],
    ['cargo', '1.2.3', '1.2.3', '2', false],
    ['cargo', '=0.9.6', '0.9.6', '0.9.6', true],
    ['cargo', '>=0.10, <0.11', '0.10', '0.11', false],
    ['cargo', '~1.2', '1.2', '1.3', false],
    ['pip', '==2.6.1', '2.6.1', '2.6.1', true],
    ['pip', '==2.6.*', '2.6', '2.7', false],
    ['pip', '~=1.4.2', '1.4.2', '1.5', false],
    ['pip', '~=1.4', '1.4', '2', false],
    ['pip', '>=3.0,<4.0,!=3.5', '3.0', '4.0', false],
    ['pip', '>=3.0', '3.0', null, false],
    ['pip', '', null, null, false],
  ] as const)('reads the %s range "%s"', (dialect, spec, min, max, exact) => {
    const range = parseRange(spec, dialect);
    expect(range?.min ?? null).toEqual(min === null ? null : parseVersion(min));
    if (!exact) expect(range?.max ?? null).toEqual(max === null ? null : parseVersion(max));
    expect(range?.exact).toBe(exact);
  });

  it('includes the upper end of a hyphen range and of <=', () => {
    for (const spec of ['1.2.3 - 2.3.4', '>=1.2.3 <=2.3.4']) {
      const max = parseRange(spec, 'npm')?.max as never;
      expect(compareVersions(parseVersion('2.3.4') as never, max)).toBeLessThan(0);
      expect(compareVersions(parseVersion('2.3.5') as never, max)).toBeGreaterThan(0);
    }
  });

  it('gives up on something that is not a range', () => {
    for (const spec of ['latest', 'workspace:*', 'github:a/b', 'file:../x']) expect(parseRange(spec, 'npm')).toBeNull();
  });

  it('checks a version against affected ranges', () => {
    const affected = '<3.2.3 || >=4.0.0 <4.0.1';
    const inside = (version: string): boolean => containsVersion(affected, parseVersion(version) as never);
    expect(['3.2.2', '3.2.3', '3.9.9', '4.0.0', '4.0.1'].filter(inside)).toEqual(['3.2.2', '4.0.0']);
    expect(containsVersion('*', parseVersion('1.0.0') as never)).toBe(true);
    expect(containsVersion('<=2.6.1', parseVersion('2.6.1') as never)).toBe(true);
  });
});

describe('manifests', () => {
  it('reads package.json', () => {
    const text = JSON.stringify({ name: 'x', dependencies: { a: '^1.0.0', '@s/b': 'npm:real@2.0.0' }, devDependencies: { c: '*' }, optionalDependencies: { d: '1' }, peerDependencies: { e: '1' }, scripts: { f: '1.0.0' } }, null, 2);
    expect(deps('web/package.json', text)).toEqual(['a ^1.0.0@4', 'real 2.0.0 =2.0.0@5', 'c *@8', 'd 1@11', 'e 1@14']);
  });

  it('reads package-lock.json in both layouts', () => {
    const v3 = JSON.stringify({ lockfileVersion: 3, packages: { '': { version: '1.0.0', dependencies: { a: '^1.0.0' } }, 'node_modules/a': { version: '1.2.3' }, 'node_modules/a/node_modules/@s/b': { version: '2.0.0' }, 'packages/own': { version: '9.9.9' } } }, null, 1);
    expect(deps('package-lock.json', v3)).toEqual(['a 1.2.3 =1.2.3@11', '@s/b 2.0.0 =2.0.0@14']);
    const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.2.3', requires: { b: '^2.0.0' }, dependencies: { b: { version: '2.0.0' } } } } }, null, 1);
    expect(deps('npm-shrinkwrap.json', v1)).toEqual(['a 1.2.3 =1.2.3@5', 'b 2.0.0 =2.0.0@11']);
    // Version 2 holds both layouts, and each package counts once.
    const v2 = JSON.stringify({ lockfileVersion: 2, packages: { 'node_modules/a': { version: '1.2.3' } }, dependencies: { a: { version: '1.2.3' } } }, null, 1);
    expect(deps('package-lock.json', v2)).toEqual(['a 1.2.3 =1.2.3@5']);
  });

  it('reads requirements files', () => {
    const text = [
      '# pycrypto==1.0',
      'pycrypto==2.6.1  # legacy',
      'PyJWT[crypto]>=1.7,<2 ; python_version < "3.8"',
      'ecdsa',
      'Flask_Thing == 1.0 \\',
      '    --hash=sha256:abc',
      '-r other.txt',
      '-e git+https://example.com/x.git#egg=rsa',
      'thing @ https://example.com/thing.whl',
      '--index-url http://pypi.internal/simple',
    ].join('\n');
    expect(deps('requirements.txt', text)).toEqual(['pycrypto ==2.6.1 =2.6.1@2', 'pyjwt >=1.7,<2@3', 'ecdsa @4', 'flask-thing == 1.0 =1.0@5', 'rsa git+https://example.com/x.git#egg=rsa@8', 'thing https://example.com/thing.whl@9', 'pip index http://pypi.internal/simple@10']);
    expect(deps('requirements/prod.txt', 'rsa==4.0')).toHaveLength(1);
    expect(deps('dev-requirements.in', 'rsa==4.0')).toHaveLength(1);
    expect(deps('notes.txt', 'rsa==4.0')).toEqual([]);
  });

  it('reads pyproject.toml for pip, Poetry and uv', () => {
    const text = [
      '[build-system]',
      'requires = ["setuptools>=61"]',
      '[project]',
      'dependencies = [',
      '  "python-jose[cryptography]==3.3.0",',
      ']',
      '[project.optional-dependencies]',
      'ssh = ["paramiko~=2.7"]',
      '[dependency-groups]',
      'dev = ["rsa>=4"]',
      '[tool.poetry.dependencies]',
      'python = "^3.11"',
      'ecdsa = "^0.18"',
      'cryptography = { version = "41.0.0", optional = true }',
      '[tool.poetry.group.test.dependencies]',
      'pycrypto = "*"',
      '[tool.other]',
      'rsa = "1.0"',
    ].join('\n');
    expect(deps('pyproject.toml', text)).toEqual([
      'setuptools >=61@2',
      'python-jose ==3.3.0 =3.3.0@5',
      'paramiko ~=2.7@8',
      'rsa >=4@10',
      'ecdsa ^0.18@13',
      'cryptography 41.0.0 =41.0.0@14',
      'pycrypto *@16',
    ]);
  });

  it('reads go.mod with blocks and replacements', () => {
    const text = [
      'module example.com/x',
      'go 1.24',
      'require github.com/dgrijalva/jwt-go v3.2.0+incompatible',
      'require (',
      '\tgolang.org/x/crypto v0.14.0 // indirect',
      '\t// github.com/none/none v1.0.0',
      '\tgithub.com/old/mod v1.0.0',
      '\tgithub.com/local/mod v1.0.0',
      ')',
      'replace github.com/old/mod => github.com/golang-jwt/jwt/v4 v4.4.0',
      'replace github.com/local/mod v1.0.0 => ../mod',
      'exclude github.com/skip/me v1.0.0',
    ].join('\n');
    expect(deps('go.mod', text)).toEqual([
      'github.com/dgrijalva/jwt-go v3.2.0+incompatible =3.2.0@3',
      'golang.org/x/crypto v0.14.0 =0.14.0@5',
      'github.com/golang-jwt/jwt/v4 v4.4.0 =4.4.0@7',
    ]);
  });

  it('reads Cargo.toml including targets, workspaces and renames', () => {
    const text = [
      '[package]',
      'name = "x"',
      'version = "1.0.0"',
      '[dependencies]',
      'rsa = "0.9"',
      'tls = { package = "openssl", version = "=0.10.55" }',
      'local = { path = "../local" }',
      'shared.workspace = true',
      '[dev-dependencies]',
      'md5 = "0.7"',
      "[target.'cfg(unix)'.dependencies]",
      'sha1 = "0.10"',
      '[workspace.dependencies.ring]',
      'version = "0.16.20"',
      '[features]',
      'rsa = ["dep:rsa"]',
    ].join('\n');
    expect(deps('Cargo.toml', text)).toEqual(['rsa 0.9@5', 'openssl =0.10.55 =0.10.55@6', 'md5 0.7@10', 'sha1 0.10@12', 'ring 0.16.20@14']);
  });
});

describe('auditing dependencies', () => {
  it('flags every package the brief names', () => {
    const found = [
      ...audit(npm({ 'node-rsa': '1.1.1', 'crypto-js': '4.1.1', md5: '2.3.0', sha1: '1.1.1', jsonwebtoken: '8.5.1' })),
      ...audit(file('requirements.txt', 'pycrypto==2.6.1\necdsa==0.18.0\n')),
      ...audit(file('Cargo.toml', '[dependencies]\nopenssl = "=0.10.55"\n')),
    ];
    expect(found).toEqual([
      'deps/quantum-vulnerable MEDIUM node-rsa 1.1.1 package.json:3',
      'deps/unmaintained CRITICAL crypto-js 4.1.1 package.json:4',
      'deps/broken-algorithm MEDIUM md5 2.3.0 package.json:5',
      'deps/broken-algorithm MEDIUM sha1 1.1.1 package.json:6',
      'deps/vulnerable-version HIGH jsonwebtoken 8.5.1 package.json:7',
      'deps/unmaintained CRITICAL pycrypto 2.6.1 requirements.txt:1',
      'deps/quantum-vulnerable MEDIUM ecdsa 0.18.0 requirements.txt:2',
      'deps/vulnerable-version HIGH ecdsa 0.18.0 requirements.txt:2',
      'deps/vulnerable-version HIGH openssl 0.10.55 Cargo.toml:2',
    ]);
  });

  it('says nothing about current, maintained packages', () => {
    expect(audit(npm({ express: '5.0.0', jose: '^6.3.0', jsonwebtoken: '^9.0.2', '@noble/post-quantum': '0.8.1' }))).toEqual([]);
    expect(audit(file('requirements.txt', 'cryptography==51.0.1\nrequests\n'))).toEqual([]);
    expect(audit(file('go.mod', 'require github.com/golang-jwt/jwt/v5 v5.3.0\n'))).toEqual([]);
  });

  it('names a target version and a migration target in the finding itself', () => {
    const { findings } = scanText('package.json', npm({ jsonwebtoken: '8.5.1', 'node-rsa': '1.1.1' }).content);
    const jwt = only(findings, 'deps/vulnerable-version');
    expect(jwt.why).toContain('CVE-2022-23539');
    expect(jwt.fix.join(' ')).toContain('9.0.0');
    expect(jwt.replacement).toContain('jose');
    const rsa = only(findings, 'deps/quantum-vulnerable');
    expect(rsa.replacement).toMatch(/node:crypto|@noble\/post-quantum/);
    expect(rsa.snippet.lines[rsa.snippet.highlight - rsa.snippet.startLine]).toContain('node-rsa');
  });

  it('offers a replacement when no version is fixed', () => {
    const { findings } = scanText('requirements.txt', 'ecdsa==0.19.2\n');
    const finding = only(findings, 'deps/vulnerable-version');
    expect(finding.fix.join(' ')).toMatch(/no fixed version/i);
    expect(finding.replacement).toContain('cryptography');
  });

  it('names the best version when only some problems are fixed', () => {
    const finding = only(scanText('requirements.txt', 'ecdsa==0.18.0\n').findings, 'deps/vulnerable-version');
    expect(finding.fix.join(' ')).toContain('Upgrade ecdsa to 0.19.2 or later');
    expect(finding.fix.join(' ')).toContain('CVE-2024-23342 has no fix');
    expect(finding.replacement).toContain('cryptography');
  });

  it('is milder when the range already allows a fixed version', () => {
    expect(audit(npm({ jsonwebtoken: '^8.5.1' }))).toEqual(['deps/vulnerable-version HIGH jsonwebtoken ^8.5.1 package.json:3']);
    expect(audit(npm({ jsonwebtoken: '>=8.5.1' }))).toEqual(['deps/vulnerable-version LOW jsonwebtoken >=8.5.1 package.json:3']);
  });

  it('uses the locked version for direct dependencies and reports each package once', () => {
    const lock = (version: string): SourceFile =>
      file('package-lock.json', JSON.stringify({ packages: { '': {}, 'node_modules/jsonwebtoken': { version }, 'node_modules/elliptic': { version: '6.6.1' }, 'node_modules/x/node_modules/elliptic': { version: '6.6.1' } } }, null, 1));
    expect(audit(npm({ jsonwebtoken: '>=8.5.1' }), lock('9.0.3'))).toEqual(['deps/quantum-vulnerable LOW elliptic 6.6.1 package-lock.json:8', 'deps/vulnerable-version LOW elliptic 6.6.1 package-lock.json:8']);
    expect(audit(npm({ jsonwebtoken: '>=8.5.1' }), lock('8.5.1'))[0]).toBe('deps/vulnerable-version HIGH jsonwebtoken 8.5.1 package.json:3');
    // A workspace member uses the lockfile at the root.
    const member = file('packages/api/package.json', npm({ jsonwebtoken: '>=8.5.1' }).content);
    expect(audit(member, lock('8.5.1'))[0]).toBe('deps/vulnerable-version HIGH jsonwebtoken 8.5.1 packages/api/package.json:3');
  });

  it('flags crypto packages without any version, unless a lockfile pins them', () => {
    expect(audit(file('requirements.txt', 'cryptography\nrequests\n'))).toEqual(['deps/unpinned LOW cryptography requirements.txt:1']);
    expect(audit(npm({ jose: 'latest' }))).toEqual(['deps/unpinned LOW jose latest package.json:3']);
    expect(audit(npm({ jose: '*' }), file('package-lock.json', '{"packages":{"node_modules/jose":{"version":"6.3.1"}}}'))).toEqual([]);
  });

  it('flags packages that are fetched without encryption', () => {
    expect(audit(npm({ left: 'http://example.com/left.tgz', right: 'git://example.com/right.git', fine: 'git+https://example.com/fine.git' }))).toEqual([
      'deps/insecure-source MEDIUM left package.json:3',
      'deps/insecure-source MEDIUM right package.json:4',
    ]);
    expect(audit(file('requirements.txt', '--index-url http://pypi.internal/simple\nrequests==2.0\n--extra-index-url https://ok.example/simple\n'))).toEqual(['deps/insecure-source MEDIUM pip index requirements.txt:1']);
    // pip and Cargo accept plain HTTP on this machine for development.
    expect(audit(file('requirements.txt', '--index-url http://localhost:3141/simple\n'))).toEqual([]);
  });

  it('lists crypto libraries with a package URL, including the good ones', () => {
    const [report] = auditDependencies([npm({ 'node-rsa': '1.1.1', '@noble/post-quantum': '0.8.1', express: '5.0.0', jose: '^5.0.0' })]);
    expect(report?.libraries.map(({ name, version, status, purl }) => [name, version, status, purl])).toEqual([
      ['node-rsa', '1.1.1', 'classical', 'pkg:npm/node-rsa@1.1.1'],
      ['@noble/post-quantum', '0.8.1', 'post-quantum', 'pkg:npm/%40noble/post-quantum@0.8.1'],
      ['jose', undefined, 'review', 'pkg:npm/jose'],
    ]);
    expect(report?.assets.map(({ name, usage, line }) => [name, usage, line])).toEqual([['RSA', 'library', 3]]);
  });

  it('counts a library as post-quantum only from the version that added it', () => {
    const status = (spec: string): string | undefined => auditDependencies([npm({ jose: spec })])[0]?.libraries[0]?.status;
    expect([status('6.0.13'), status('6.1.0'), status('^6.2.0')]).toEqual(['review', 'post-quantum', 'post-quantum']);
  });

  it('never shows credentials from a registry address', () => {
    const { findings } = scanText('package.json', '{\n "dependencies": {\n  "left": "http://bob:hunter2hunter2@example.com/left.tgz"\n }\n}');
    expect(only(findings, 'deps/insecure-source')).toBeDefined();
    expect(JSON.stringify(findings)).not.toContain('hunter2');
  });

  it('can be suppressed in formats that have comments', () => {
    const { findings, suppressed } = scanText('requirements.txt', '# qrypsol-ignore deps/unmaintained migration is planned\npycrypto==2.6.1\n');
    expect(findings).toEqual([]);
    expect(suppressed).toBe(1);
  });
});

describe('the package data', () => {
  const ecosystems = { npm: 'npm', PyPI: 'pip', Go: 'go', 'crates.io': 'cargo' } as const;

  it('has a readable range and severity for every advisory', () => {
    for (const packages of Object.values(ADVISORIES)) {
      for (const [name, rows] of Object.entries(packages)) {
        for (const [id, severity, affected] of rows) {
          expect(id, name).toMatch(/^(CVE|GHSA|RUSTSEC|GO|PYSEC)-/);
          expect(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']).toContain(severity);
          for (const part of affected.split(' || ')) expect(part, `${name} ${id}`).toMatch(/^(\*|(>=\S+)?( ?<=?\S+)?)$/);
        }
      }
    }
  });

  it('has a reason and a target for every package that gets a finding', () => {
    for (const ecosystem of Object.keys(ecosystems)) {
      for (const [name, info] of Object.entries(PACKAGES[ecosystem as keyof typeof PACKAGES])) {
        if (info.status === 'post-quantum') continue;
        expect(info.use, name).toMatch(/\w{3}/);
      }
    }
  });

  it('never recommends a package it reports as unmaintained', () => {
    for (const packages of Object.values(PACKAGES)) {
      const retired = Object.entries(packages).flatMap(([name, info]) => (info.status === 'unmaintained' ? [name] : []));
      for (const [name, info] of Object.entries(packages)) {
        const words = (info.use ?? '').split(/[\s,()]+/);
        for (const bad of retired) expect(words, `${name} recommends ${bad}`).not.toContain(bad);
      }
    }
  });
});

describe('hostile manifests', () => {
  it.each([
    ['requirements.txt', `rsa${' '.repeat(200_000)}==1`],
    ['requirements.txt', `rsa${'['.repeat(200_000)}`],
    ['requirements.txt', `${'a-'.repeat(100_000)}==1`],
    ['requirements.txt', 'rsa==' + '1.'.repeat(100_000)],
    ['requirements.txt', '\\\n'.repeat(100_000)],
    ['package.json', `{"dependencies":{"node-rsa":"${'>=1 '.repeat(50_000)}"}}`],
    ['package.json', `{"dependencies":{"node-rsa":"${'1.'.repeat(100_000)}"}}`],
    ['package.json', `{"dependencies":{"node-rsa":"${'\\'.repeat(200_000)}`],
    ['pyproject.toml', `[${'a.'.repeat(100_000)}`],
    ['pyproject.toml', `a = """${'"" '.repeat(80_000)}`],
    ['Cargo.toml', `[dependencies]\n${'x = {'.repeat(50_000)}`],
    ['go.mod', `require (${'\n'.repeat(200_000)}`],
    ['go.mod', `require ${' '.repeat(200_000)}x`],
  ])('reads a hostile %s quickly', (path, content) => {
    const started = performance.now();
    auditDependencies([file(path, content)]);
    expect(performance.now() - started).toBeLessThan(1500);
  });
});

describe('dependencies in a scan', () => {
  const run = (): Promise<ScanRun> => scan(FIXTURE);

  it('finds the vulnerable packages of the fixture in every ecosystem', async () => {
    const { findings, libraries } = await run();
    const found = findings.filter((finding) => finding.ruleId.startsWith('deps/')).map(({ ruleId, subject, file }) => `${ruleId.slice(5)} ${subject} ${file}`);
    expect(found.sort()).toEqual([
      'broken-algorithm md5 2.3.0 package.json',
      'broken-algorithm sha1 1.1.1 package.json',
      'insecure-source legacy-widgets package.json',
      'quantum-vulnerable ecdsa 0.18.0 requirements.txt',
      'quantum-vulnerable elliptic 6.5.4 package-lock.json',
      'quantum-vulnerable node-rsa 1.1.1 package.json',
      'quantum-vulnerable rsa 0.9 services/ledger/Cargo.toml',
      'unmaintained crypto-js 4.1.1 package.json',
      'unmaintained github.com/dgrijalva/jwt-go 3.2.0 services/gateway/go.mod',
      'unmaintained pycrypto 2.6.1 requirements.txt',
      'vulnerable-version cryptography >=41.0.0 requirements.txt',
      'vulnerable-version ecdsa 0.18.0 requirements.txt',
      'vulnerable-version elliptic 6.5.4 package-lock.json',
      'vulnerable-version golang.org/x/crypto 0.14.0 services/gateway/go.mod',
      'vulnerable-version jsonwebtoken 8.5.1 package.json',
      'vulnerable-version openssl 0.10.55 services/ledger/Cargo.toml',
      'vulnerable-version rsa 0.9 services/ledger/Cargo.toml',
    ]);
    expect(libraries.find((library) => library.name === 'github.com/cloudflare/circl')?.status).toBe('post-quantum');
  });

  it('puts the packages into the CBOM with what they provide', async () => {
    const cbom = buildCbom(await run()) as { components: { type: string; name: string; version?: string; purl?: string; 'bom-ref': string }[]; dependencies: { ref: string; dependsOn?: string[]; provides?: string[] }[] };
    const library = cbom.components.find((component) => component.name === 'node-rsa');
    expect(library).toMatchObject({ type: 'library', version: '1.1.1', purl: 'pkg:npm/node-rsa@1.1.1' });
    const links = cbom.dependencies.find((dependency) => dependency.ref === library?.['bom-ref']);
    const names = (links?.provides ?? []).map((ref) => cbom.components.find((component) => component['bom-ref'] === ref)?.name);
    expect(names).toEqual(['RSA']);
    expect(cbom.dependencies[0]?.dependsOn).toContain(library?.['bom-ref']);
    const refs = cbom.components.map((component) => component['bom-ref']);
    expect(new Set(refs).size).toBe(refs.length);
  });

  it('shows the packages in the dashboard and one section per package in the fix plan', async () => {
    const result = await run();
    const plan = buildPlan(result, 'claude');
    const html = buildHtml(result, plan);
    expect(html).toContain('Crypto dependencies');
    expect(html).toContain('github.com/dgrijalva/jwt-go');
    expect(plan).toContain('Move that module to WebCrypto');
    expect(plan).toContain('pycryptodome keeps the same Crypto module names');
  });

  it('reads lockfiles that are larger than the limit for source code', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'qrypsol-lock-'));
    try {
      const packages: Record<string, unknown> = {};
      for (let i = 0; i < 30_000; i++) packages[`node_modules/pkg-${i}`] = { version: '1.0.0', resolved: `https://registry.npmjs.org/pkg-${i}/-/pkg-${i}-1.0.0.tgz` };
      packages['node_modules/elliptic'] = { version: '6.5.4' };
      const text = JSON.stringify({ lockfileVersion: 3, packages }, null, 2);
      expect(text.length).toBeGreaterThan(MAX_FILE_BYTES);
      await writeFile(join(dir, 'package-lock.json'), text);
      const result = await scan(dir);
      expect(result.coverage.skippedLarge).toBe(0);
      expect(result.findings.map((finding) => finding.ruleId)).toContain('deps/vulnerable-version');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

it('lists dependencies after problems in the code of the same severity', () => {
  const findings = ['deps/unmaintained', 'secret/openai-key', 'pqc/rsa', 'web/eval'].map((ruleId) => ({ ruleId, severity: 'HIGH', file: 'a', line: 1 }) as Finding);
  expect(findings.sort(compareFindings).map(({ ruleId }) => ruleId)).toEqual(['pqc/rsa', 'secret/openai-key', 'web/eval', 'deps/unmaintained']);
});

describe('qrypsol deps', () => {
  const run = (...args: string[]): { status: number | null; stdout: string } => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, 'deps', ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0' } });
    return { status, stdout: stdout + stderr };
  };

  it('prints the packages, the problems and where to move, and writes nothing', () => {
    const before = readdirSync(process.cwd());
    const { status, stdout } = run(FIXTURE);
    expect(status).toBe(0);
    for (const text of ['node-rsa', 'pycrypto', 'CVE-2022-23539', 'github.com/golang-jwt/jwt/v5', 'package.json', 'Advisory data from']) expect(stdout).toContain(text);
    expect(readdirSync(process.cwd())).toEqual(before);
  });

  it('gates on dependency findings only', () => {
    expect(run(FIXTURE, '--fail-on', 'critical').status).toBe(1);
    const dir = mkdtempSync(join(tmpdir(), 'qrypsol-deps-'));
    try {
      writeFileSync(join(dir, 'requirements.txt'), 'requests==2.0\n');
      // A weak hash in code belongs to `scan`.
      writeFileSync(join(dir, 'app.py'), 'import hashlib\nhashlib.md5(b"x")\n');
      const { status, stdout } = run(dir, '--fail-on', 'low');
      expect(status).toBe(0);
      expect(stdout).toContain('No crypto packages');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('accepts a single manifest and explains when there is none', () => {
    expect(run(join(FIXTURE, 'requirements.txt')).stdout).toContain('pycrypto');
    expect(run(join(FIXTURE, 'legacy')).stdout).toContain('No dependency manifests');
    expect(run(join(FIXTURE, 'missing')).status).toBe(1);
  });
});
