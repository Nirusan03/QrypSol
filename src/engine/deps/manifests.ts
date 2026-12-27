import { baseName } from '../filetype.js';
import { LineIndex } from '../text.js';
import type { Ecosystem, SourceFile } from '../types.js';
import { visitJson, visitToml } from './entries.js';
import { parseRange, type VersionRange } from './versions.js';

export type ManifestKind = 'package.json' | 'package-lock' | 'requirements' | 'pyproject' | 'go.mod' | 'cargo';

export interface Dependency {
  ecosystem: Ecosystem;
  /** The name in the registry, normalized where the registry does that. */
  name: string;
  /** What the manifest says, for example `^8.5.1`. Empty when it names no version. */
  spec: string;
  /** Set when exactly one version is possible. */
  version?: string;
  /** Null when the spec is not a version, such as a URL or a tag. */
  range: VersionRange | null;
  line: number;
  /** Where npm installs it, for example `node_modules/a/node_modules/b`. Set for lockfiles only. */
  installPath?: string;
}

export function manifestKind(path: string): ManifestKind | null {
  const name = baseName(path);
  if (name === 'package.json') return 'package.json';
  if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') return 'package-lock';
  if (name === 'pyproject.toml') return 'pyproject';
  if (name === 'go.mod') return 'go.mod';
  if (name === 'Cargo.toml') return 'cargo';
  const isList = /\.(?:txt|in)$/i.test(name) && (/(?:^|[-_.])(?:requirements|constraints)(?:[-_.]|$)/i.test(name.slice(0, 200)) || /(?:^|\/)requirements\/[^/]*$/i.test(path));
  return isList ? 'requirements' : null;
}

const NPM_TABLES = new Set(['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']);

const dependency = (ecosystem: Ecosystem, name: string, spec: string, range: VersionRange | null, version: string | undefined, line: number): Dependency => ({
  ecosystem,
  name,
  spec,
  ...(version === undefined ? {} : { version }),
  range,
  line,
});

const withoutOperator = (spec: string): string => spec.trim().replace(/^[=v \t]+/, '').split(/[\s,]/)[0] ?? '';

function npm(name: string, spec: string, line: number): Dependency {
  const alias = /^npm:(@?[^@]+)(?:@(.*))?$/.exec(spec);
  const [real, wanted] = alias ? [alias[1] as string, alias[2] ?? ''] : [name, spec];
  const range = parseRange(wanted, 'npm');
  return dependency('npm', real, wanted, range, range?.exact ? withoutOperator(wanted) : undefined, line);
}

function readPackageJson(text: string, lines: LineIndex): Dependency[] {
  const found: Dependency[] = [];
  visitJson(text, (path, value, offset) => {
    if (path.length === 2 && NPM_TABLES.has(path[0] as string)) found.push(npm(path[1] as string, value.trim(), lines.lineAt(offset)));
  });
  return found;
}

function readPackageLock(text: string, lines: LineIndex): Dependency[] {
  const modern: Dependency[] = [];
  const legacy: Dependency[] = [];
  visitJson(text, (path, value, offset) => {
    if (path.at(-1) !== 'version') return;
    const add = (list: Dependency[], name: string, installPath: string): void => {
      list.push({ ...dependency('npm', name, value, parseRange(value, 'npm'), value, lines.lineAt(offset)), installPath });
    };
    if (path[0] === 'packages' && path.length === 3) {
      const [, name] = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path[1] as string) ?? [];
      if (name) add(modern, name, path[1] as string);
    } else if (path[0] === 'dependencies' && path.length % 2 === 1 && path.every((part, index) => index % 2 === 1 || index === path.length - 1 || part === 'dependencies')) {
      add(legacy, path.at(-2) as string, path.filter((_, index) => index % 2 === 1).map((name) => `node_modules/${name}`).join('/'));
    }
  });
  return modern.length > 0 ? modern : legacy;
}

const pypiName = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, '-');

function pip(name: string, spec: string, line: number): Dependency {
  const range = parseRange(spec, 'pip');
  // Poetry reads a bare 1.2.3 as an exact version, which is what parseRange does too.
  return dependency('PyPI', pypiName(name), spec, range, range?.exact ? withoutOperator(spec.replace(/^===?/, '')) : undefined, line);
}

const PEP508 = /^([A-Za-z0-9][A-Za-z0-9._-]{0,200})[ \t]{0,20}(?:\[[^\]]{0,500}\])?[ \t]{0,20}(.{0,1000})/;

/** One requirement as PEP 508 defines it: `name[extra] >=1,<2 ; marker` or `name @ url`. */
function requirement(text: string, line: number): Dependency | null {
  const match = PEP508.exec(text);
  if (!match) return null;
  const rest = (match[2] ?? '').trim();
  if (rest.startsWith('@')) return pip(match[1] as string, rest.slice(1).trim().split(/\s/)[0] ?? '', line);
  const spec = (rest.split(';')[0] ?? '').replace(/^\(|\)$/g, '').trim();
  return /^$|^[<>=!~]/.test(spec) ? pip(match[1] as string, spec, line) : null;
}

/** An index setting is reported like a package, because everything on the list comes from there. */
export const PIP_INDEX = 'pip index';

function readRequirements(text: string): Dependency[] {
  const found: Dependency[] = [];
  let pending = '';
  let start = 1;
  text.split(/\r?\n/).forEach((raw, index) => {
    if (pending === '') start = index + 1;
    if (raw.endsWith('\\') && pending.length < 5000) {
      pending += `${raw.slice(0, -1).trim()} `;
      return;
    }
    const line = `${pending}${raw}`.replace(/(?:^|\s)#.*$/, '').trim();
    pending = '';
    const setting = /^(?:-i|--(?:extra-)?index-url|--find-links|-f)[ \t=]+(\S+)/.exec(line);
    if (setting) {
      found.push(dependency('PyPI', PIP_INDEX, setting[1] as string, null, undefined, start));
      return;
    }
    const url = line.replace(/^(?:-e|--editable)[ \t=]+/, '');
    if (/^(?:[a-z]+\+)?[a-z]+:\/\//i.test(url)) {
      const name = /#(?:.*&)?egg=([\w.-]+)/.exec(url.slice(0, 2000))?.[1];
      if (name) found.push(pip(name, url.split(/\s/)[0] as string, start));
      return;
    }
    if (line === '' || line.startsWith('-')) return;
    const parsed = requirement(line.split(/\s--/)[0] as string, start);
    if (parsed) found.push(parsed);
  });
  return found.filter((dep) => dep.name !== PIP_INDEX || /^http:/i.test(dep.spec));
}

/** Whether a TOML path points into a list of PEP 508 requirements. */
function isRequirementList(path: readonly string[]): boolean {
  const key = path.slice(0, -1).join('\0');
  return (
    /^(?:project\0dependencies|build-system\0requires|tool\0uv\0dev-dependencies)$/.test(key) ||
    (path.length === 4 && path[0] === 'project' && path[1] === 'optional-dependencies') ||
    (path.length === 3 && path[0] === 'dependency-groups') ||
    (path.length === 5 && key.startsWith('tool\0pdm\0dev-dependencies\0'))
  );
}

/** The part of a Poetry path that starts at the package name, or null. */
function poetryPackage(path: readonly string[]): readonly string[] | null {
  if (path[0] !== 'tool' || path[1] !== 'poetry') return null;
  if (path[2] === 'dependencies' || path[2] === 'dev-dependencies') return path.slice(3);
  return path[2] === 'group' && path[4] === 'dependencies' ? path.slice(5) : null;
}

function readPyproject(text: string, lines: LineIndex): Dependency[] {
  const found: Dependency[] = [];
  visitToml(text, (path, value, offset) => {
    if (isRequirementList(path)) {
      const parsed = requirement(value.trim(), lines.lineAt(offset));
      if (parsed) found.push(parsed);
      return;
    }
    const entry = poetryPackage(path);
    const isVersion = entry?.length === 1 || (entry?.length === 2 && /^(?:version|git|url)$/.test(entry[1] as string));
    if (entry && isVersion && entry[0] !== 'python') found.push(pip(entry[0] as string, value.trim(), lines.lineAt(offset)));
  });
  return found;
}

function readGoMod(text: string): Dependency[] {
  const found: { module: string; version: string; line: number }[] = [];
  const replaced = new Map<string, { module: string; version: string }>();
  let block = '';
  text.split('\n').forEach((raw, index) => {
    const words = (raw.split('//')[0] as string).trim().split(/\s+/);
    if (block === '' && words[1] === '(') {
      block = words[0] as string;
      return;
    }
    if (words[0] === ')') {
      block = '';
      return;
    }
    const directive = block || words.shift();
    if (directive === 'require' && words[0] && words[1]) found.push({ module: words[0].replace(/^"|"$/g, ''), version: words[1], line: index + 1 });
    const arrow = words.indexOf('=>');
    if (directive === 'replace' && arrow > 0) replaced.set(words[0] as string, { module: words[arrow + 1] ?? '', version: words[arrow + 2] ?? '' });
  });
  return found.flatMap(({ module, version, line }) => {
    const target = replaced.get(module) ?? { module, version };
    if (/^\.{0,2}\//.test(target.module) || target.version === '') return [];
    const clean = target.version.replace(/^v|\+incompatible$/g, '');
    return [dependency('Go', target.module, target.version, parseRange(`=${clean}`, 'cargo'), clean, line)];
  });
}

const CARGO_TABLES = new Set(['dependencies', 'dev-dependencies', 'build-dependencies']);

function readCargo(text: string, lines: LineIndex): Dependency[] {
  const tables = new Map<string, { name: string; fields: Map<string, { value: string; line: number }> }>();
  visitToml(text, (path, value, offset) => {
    const at = CARGO_TABLES.has(path[0] as string) ? 0 : path[0] === 'workspace' ? 1 : path[0] === 'target' ? 2 : -1;
    if (at === -1 || !CARGO_TABLES.has(path[at] as string)) return;
    const [name, field, ...more] = path.slice(at + 1);
    if (!name || more.length > 0) return;
    const key = path.slice(0, at + 2).join('\0');
    const entry = tables.get(key) ?? { name, fields: new Map<string, { value: string; line: number }>() };
    entry.fields.set(field ?? 'version', { value: value.trim(), line: lines.lineAt(offset) });
    tables.set(key, entry);
  });
  return [...tables.values()].flatMap(({ name, fields }) => {
    const found = fields.get('version') ?? fields.get('git');
    if (!found) return [];
    const range = parseRange(found.value, 'cargo');
    return [dependency('crates.io', fields.get('package')?.value ?? name, found.value, range, range?.exact ? withoutOperator(found.value) : undefined, found.line)];
  });
}

export function readManifest({ path, content }: SourceFile): Dependency[] {
  const kind = manifestKind(path);
  if (!kind) return [];
  const lines = new LineIndex(content);
  switch (kind) {
    case 'package.json':
      return readPackageJson(content, lines);
    case 'package-lock':
      return readPackageLock(content, lines);
    case 'requirements':
      return readRequirements(content);
    case 'pyproject':
      return readPyproject(content, lines);
    case 'go.mod':
      return readGoMod(content);
    case 'cargo':
      return readCargo(content, lines);
  }
}
