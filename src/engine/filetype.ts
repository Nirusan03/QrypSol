export type FileKind = 'js' | 'markup' | 'python' | 'go' | 'java' | 'kotlin' | 'rust' | 'php' | 'ruby' | 'nginx' | 'config' | 'docker' | 'shell' | 'code' | 'text';

const BY_EXTENSION: Record<string, FileKind> = {};
const register = (kind: FileKind, extensions: string): void => {
  for (const ext of extensions.split(' ')) BY_EXTENSION[ext] = kind;
};
register('js', 'js jsx ts tsx mjs cjs mts cts');
register('markup', 'vue svelte html htm');
register('python', 'py pyw pyi');
register('config', 'conf cnf cfg ini toml yaml yml json json5 jsonc properties tf tfvars hcl env xml');
register('shell', 'sh bash zsh mk');
register('docker', 'dockerfile');
register('go', 'go');
register('java', 'java');
register('kotlin', 'kt kts');
register('rust', 'rs');
register('php', 'php phtml');
register('ruby', 'rb rake gemspec');
/** Checked for secrets, but not for cryptography. */
register('code', 'scala cs fs vb c cc cpp cxx h hpp m mm swift dart ex exs erl pl lua');

/** Lockfiles are full of random-looking integrity hashes. */
const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'poetry.lock', 'uv.lock', 'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'go.sum']);

export const baseName = (path: string): string => path.slice(path.lastIndexOf('/') + 1);

export function extension(path: string): string {
  const name = baseName(path);
  const dot = name.lastIndexOf('.');
  return dot <= 0 ? '' : name.slice(dot + 1).toLowerCase();
}

export function fileKind(path: string, content: string): FileKind {
  const name = baseName(path);
  if (LOCKFILES.has(name)) return 'text';
  if (/^(Dockerfile|Containerfile)(\.|$)/i.test(name)) return 'docker';
  if (/^\.env(\.|$)/i.test(name)) return 'config';
  if (/^(GNU)?makefile$/i.test(name) || /^(Jenkinsfile|Vagrantfile|Procfile)$/.test(name)) return 'shell';
  if (/^Caddyfile$/i.test(name)) return 'config';
  if (/^(Gemfile|Rakefile)$/.test(name)) return 'ruby';
  const ext = extension(path);
  const kind = BY_EXTENSION[ext] ?? (/^#!.*\bpython/.test(content) ? 'python' : /^#!.*\b(ba|z|da)?sh\b/.test(content) ? 'shell' : 'text');
  const mayBeNginx = kind === 'text' ? /nginx|sites-(available|enabled)/i.test(path) : ext === 'conf';
  if (mayBeNginx && /^[ \t]*(server|http|upstream|location|ssl_\w+|proxy_\w+)\b[^\n]*[{;]/m.test(content)) return 'nginx';
  return kind;
}

export const isLockfile = (path: string): boolean => LOCKFILES.has(baseName(path));
export const isJson = (path: string): boolean => ['json', 'json5', 'jsonc'].includes(extension(path));
