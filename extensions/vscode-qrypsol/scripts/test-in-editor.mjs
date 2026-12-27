// Runs tests/editor in an installed VS Code, with an empty profile and a temporary project.
// Set VSCODE_PATH when the editor is not found. Your own windows and settings are not touched.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const candidates = [
  process.env.VSCODE_PATH,
  '/Applications/Visual Studio Code.app/Contents/MacOS/Code',
  '/Applications/Visual Studio Code.app/Contents/MacOS/Electron',
  '/usr/share/code/code',
  process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs/Microsoft VS Code/Code.exe'),
];
const editor = candidates.find((candidate) => candidate && existsSync(candidate));
if (!editor) {
  console.error('No VS Code found. Set VSCODE_PATH to its executable.');
  process.exit(1);
}

const extension = fileURLToPath(new URL('../', import.meta.url));
// Short, because the editor makes sockets in its profile, and their paths have a length limit.
const dir = mkdtempSync(path.join(process.platform === 'win32' ? os.tmpdir() : '/tmp', 'qvsc-'));
const project = path.join(dir, 'app');
mkdirSync(path.join(dir, 'user/User'), { recursive: true });
mkdirSync(project);
writeFileSync(path.join(dir, 'user/User/settings.json'), JSON.stringify({ 'telemetry.telemetryLevel': 'off', 'update.mode': 'none', 'extensions.autoUpdate': false, 'security.workspace.trust.enabled': false, 'workbench.startupEditor': 'none' }));
writeFileSync(path.join(project, 'app.ts'), "import { createHash } from 'node:crypto';\nexport function id(text: string): string {\n  return createHash('md5').update(text).digest('hex');\n}\n");
writeFileSync(path.join(project, 'requirements.txt'), 'pycrypto==2.6.1\n');

const { ELECTRON_RUN_AS_NODE: _, ...env } = process.env;
for (const name of Object.keys(env)) if (name.startsWith('VSCODE_')) delete env[name];
const result = spawnSync(
  editor,
  [project, `--extensionDevelopmentPath=${extension}`, `--extensionTestsPath=${path.join(extension, 'tests/editor/index.cjs')}`, `--user-data-dir=${path.join(dir, 'user')}`, `--extensions-dir=${path.join(dir, 'extensions')}`, '--disable-gpu', '--skip-welcome', '--skip-release-notes', '--no-cached-data'],
  { env, encoding: 'utf8', timeout: 90_000 },
);
const passed = existsSync(path.join(project, 'passed')) ? readFileSync(path.join(project, 'passed'), 'utf8') : '';
rmSync(dir, { recursive: true, force: true });
if (result.status !== 0 || !passed) {
  console.error(`${result.stdout}\n${result.stderr}\nThe editor test failed (status ${result.status}).`);
  process.exit(1);
}
console.log(`Passed in VS Code ${passed}.`);
