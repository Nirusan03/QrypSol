import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { ProjectConfig } from '../engine/config.js';
import { dig, itemsOf, parseYaml, textOf } from '../engine/iac/yaml.js';
import { PathFilter } from '../engine/ignore.js';
import { decode, isIgnoredFolder, readConfig } from '../engine/walker.js';

export interface DetectedProject {
  /** Path from the workspace, with `/`. */
  path: string;
  /** `folder` for the usual places, `workspace` when a package manager lists it, `repository` for a nested Git repository. */
  kind: 'folder' | 'workspace' | 'repository';
}

/** Folders that hold one project per subfolder, by convention. */
export const PROJECT_FOLDERS = ['packages', 'apps', 'services', 'libs'] as const;
/** Deep enough for `teams/payments/services/api`, and quick in large trees. */
const MAX_DEPTH = 5;

/** What package.json or pnpm-workspace.yaml says about workspaces, as gitignore patterns from the root. */
async function declaredWorkspaces(root: string): Promise<PathFilter | null> {
  const read = (name: string): Promise<string> => fs.readFile(path.join(root, name)).then(decode, () => '');
  const [manifest, pnpm] = await Promise.all([read('package.json'), read('pnpm-workspace.yaml')]);
  let declared: unknown;
  try {
    const { workspaces } = JSON.parse(manifest || '{}') as { workspaces?: unknown };
    declared = Array.isArray(workspaces) ? workspaces : (workspaces as { packages?: unknown } | undefined)?.packages;
  } catch {
    // A broken package.json is not the business of this command.
  }
  const patterns = [
    ...(Array.isArray(declared) ? declared.filter((entry) => typeof entry === 'string') : []),
    ...(pnpm ? parseYaml(pnpm).flatMap((document) => itemsOf(dig(document, 'packages')).map((item) => textOf(item) ?? '')) : []),
  ].filter(Boolean);
  if (patterns.length === 0) return null;
  // `site` means the folder at the root, and `plugins/**` also plugins itself.
  return new PathFilter(patterns.map((pattern) => pattern.replace(/^(!?)(?:\.?\/)?/, '$1/').replace(/\/+$/, '')));
}

/** Finds the projects of a monorepo, or of a folder with several repositories. Projects inside another one belong to it. */
export async function detectProjects(root: string, settings?: ProjectConfig): Promise<DetectedProject[]> {
  const { filter } = settings ?? (await readConfig(root));
  const declared = await declaredWorkspaces(root);
  const found: DetectedProject[] = [];
  const visit = async (dir: string, depth: number): Promise<void> => {
    const entries = await fs.readdir(path.join(root, dir), { withFileTypes: true }).catch(() => []);
    const names = new Set(entries.map((entry) => entry.name));
    const kind = dir === '' ? null : kindOf(dir, names, declared);
    if (kind) {
      found.push({ path: dir, kind });
      return;
    }
    if (depth === MAX_DEPTH) return;
    const folders = entries.filter((entry) => entry.isDirectory() && !isIgnoredFolder(entry.name)).map((entry) => (dir ? `${dir}/${entry.name}` : entry.name));
    await Promise.all(folders.filter((folder) => !filter.ignores(folder, true)).map((folder) => visit(folder, depth + 1)));
  };
  await visit('', 0);
  return found.sort((a, b) => (a.path < b.path ? -1 : 1));
}

function kindOf(dir: string, names: ReadonlySet<string>, declared: PathFilter | null): DetectedProject['kind'] | null {
  // A submodule has a file named .git instead of a folder.
  if (names.has('.git')) return 'repository';
  if (declared && names.has('package.json') && declared.ignores(dir, true)) return 'workspace';
  const [parent = '', name = '', scoped, ...rest] = dir.split('/');
  if (!(PROJECT_FOLDERS as readonly string[]).includes(parent) || name === '' || name.startsWith('.')) return null;
  // packages/@acme/core: the scope is a folder of its own.
  const depth = name.startsWith('@') ? scoped !== undefined && rest.length === 0 : scoped === undefined;
  return depth ? 'folder' : null;
}
