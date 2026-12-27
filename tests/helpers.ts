import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { type FileReport, scanFile } from '../src/engine/index.js';

export const FIXTURE = fileURLToPath(new URL('../test-fixtures/vulnerable-app', import.meta.url));

/** The built command. Run `npm run build` first. */
export const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));

export const scanText = (path: string, content: string): FileReport => scanFile({ path, content });

/** `rule@line` for every finding, in source order. */
export const hits = (path: string, content: string): string[] =>
  scanText(path, content)
    .findings.sort((a, b) => a.line - b.line || (a.ruleId < b.ruleId ? -1 : 1))
    .map((finding) => `${finding.ruleId}@${finding.line}`);

/** Joins fragments, so this repository never contains a string that looks like a live credential. */
export const fake = (...parts: string[]): string => parts.join('');

/** A Git repository in a temporary folder. Settings of the machine that runs the tests do not reach it. */
export class TestRepo {
  readonly dir: string;
  readonly env: NodeJS.ProcessEnv;
  private readonly root = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'qrypsol repo-')));

  constructor() {
    this.env = { PATH: process.env['PATH'], HOME: this.root, GIT_CONFIG_GLOBAL: path.join(this.root, 'global.gitconfig'), GIT_CONFIG_NOSYSTEM: '1', NO_COLOR: '1' };
    this.dir = path.join(this.root, "it's a repo");
    mkdirSync(this.dir);
    this.git('init', '-q', '-b', 'main');
    this.git('config', 'user.name', 'Test');
    this.git('config', 'user.email', 'test@example.com');
  }

  git(...args: string[]): string {
    return execFileSync('git', args, { cwd: this.dir, env: this.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  }

  write(files: Record<string, string | Buffer>): void {
    for (const [name, content] of Object.entries(files)) {
      const file = path.join(this.dir, name);
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, content);
    }
  }

  commit(files: Record<string, string | Buffer>): void {
    this.write(files);
    this.git('add', '-A');
    this.git('commit', '-q', '--no-verify', '-m', 'x');
  }

  remove(): void {
    rmSync(this.root, { recursive: true, force: true });
  }
}
