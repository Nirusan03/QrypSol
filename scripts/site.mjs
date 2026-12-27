// Writes real command output into docs/index.html. Run it with "npm run site" after a change to the output.
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const PAGE = path.join(ROOT, 'docs/index.html');
const CLI = path.join(ROOT, 'dist/cli.js');
const APP = path.join(ROOT, 'test-fixtures/vulnerable-app');
const STYLES = { 1: 'b', 2: 'd' };
const COLORS = { 31: 'red', 32: 'green', 33: 'yellow', 34: 'blue', 36: 'cyan', 41: 'badge', 90: 'line' };

const escape = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** Turns terminal colours into spans that never cross a line, so the page can print line by line. */
function toHtml(output) {
  let styles = new Set();
  let color = '';
  const convert = (line) => {
    const spans = [];
    for (const part of line.split(/(\x1b\[[\d;]*m)/)) {
      const codes = /^\x1b\[([\d;]*)m$/.exec(part)?.[1];
      if (codes === undefined) {
        const name = part.trim() ? [...styles, color].filter(Boolean).join(' ') : '';
        if (spans.at(-1)?.name === name) spans.at(-1).text += part;
        else if (part) spans.push({ name, text: part });
        continue;
      }
      for (const code of codes.split(';').map(Number)) {
        if (code === 0 || code === 22) styles = new Set();
        if (code === 0 || code === 39 || code === 49) color = '';
        if (STYLES[code]) styles.add(STYLES[code]);
        if (COLORS[code]) color = COLORS[code];
      }
    }
    return spans.map(({ name, text }) => (name ? `<i class="${name}">${escape(text)}</i>` : escape(text))).join('');
  };
  return output.split('\n').map(convert).join('\n');
}

function run(command, args, cwd) {
  const { stdout, stderr } = spawnSync(command, args, { cwd, encoding: 'utf8', env: { ...process.env, FORCE_COLOR: '1', NO_COLOR: undefined, COLUMNS: '100' } });
  return { stdout, stderr };
}
/** Everything after the banner, which the page shows as its logo. */
const body = (text) => text.slice(text.indexOf('\n', text.indexOf('checked on your machine')) + 1).trim();

function scanDemo(temp) {
  return body(run(process.execPath, [CLI, 'scan', '.', '--sarif', '--fail-on', 'critical', '--output', temp], APP).stdout).replaceAll(`${temp}/`, '').replaceAll(`${path.relative(APP, temp)}/`, '');
}

function hardenDemo() {
  const output = body(run(process.execPath, [CLI, 'harden', '.'], APP).stdout);
  // The first two checks are enough for a preview.
  const second = output.indexOf('✗', output.indexOf('✗') + 1);
  return output.slice(0, second).trim();
}

function guardDemo(temp) {
  const git = (...args) => run('git', args, temp);
  git('init', '--quiet');
  execFileSync(process.execPath, [CLI, 'guard', 'install'], { cwd: temp, stdio: 'ignore' });
  // Joined here, so this file does not contain something that looks like a live key.
  const key = ['sk', 'live', 'a8Kd72mVx91LpQz40TnB'].join('_');
  writeFileSync(path.join(temp, 'pay.js'), `import crypto from 'node:crypto';\nexport const sign = crypto.createSign('RSA-SHA256');\nconst stripe = new Stripe('${key}');\n`);
  git('add', '--all');
  const { stdout, stderr } = git('-c', 'user.name=demo', '-c', 'user.email=demo@example.com', 'commit', '--message', 'Add payments');
  return `${stdout}${stderr}`.trim();
}

/** Turns saved `qrypsol probe` output into HTML. The probe needs a network, so it is not run here. */
export const probeDemo = (output) => toHtml(body(output));

export function demos() {
  const temp = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-site-'));
  try {
    return { guard: toHtml(guardDemo(temp)), scan: toHtml(scanDemo(temp)), harden: toHtml(hardenDemo()) };
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

const block = (name) => new RegExp(`(<pre[^>]* id="out-${name}"[^>]*>)([^]*?)</pre>`);
/** The text of one demo in the page. */
export const demoIn = (page, name) => block(name).exec(page)?.[2];

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  let page = readFileSync(PAGE, 'utf8');
  for (const [name, html] of Object.entries(demos())) page = page.replace(block(name), (_, open) => `${open}${html}</pre>`);
  writeFileSync(PAGE, page);
  console.log('Updated docs/index.html');
}
