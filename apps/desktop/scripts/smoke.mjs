// Starts the real app, uses it like a person would, and fails when something is off.
//   npm run smoke                      the build in dist/
//   npm run smoke -- --packaged        the app that electron-builder left in release/
//   npm run smoke -- <executable>      an installed app
// SMOKE_SHOTS=<folder> saves a picture of every view.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';

const HERE = import.meta.dirname;
const FIXTURE = path.join(HERE, '../../../test-fixtures/vulnerable-app');
const VIEWS = ['Scan project', 'Infrastructure', 'Live server', 'Dependencies', 'History and watch'];
const METHODS = ['auditDependencies', 'cancel', 'chooseFolder', 'chooseZip', 'clearHistory', 'copyPlan', 'copyPrompt', 'exportReport', 'getWatch', 'harden', 'listHistory', 'onProgress', 'onWatch', 'openLink', 'probe', 'removeHistory', 'scan', 'startWatch', 'stopWatch', 'useDropped'];

/** electron-builder names the folder after the system, and adds the processor when it is not x64. */
function findPackaged() {
  const release = path.join(HERE, '../release');
  const suffix = process.arch === 'x64' ? '' : `-${process.arch}`;
  const file = { darwin: `mac${suffix}/QrypSol.app/Contents/MacOS/QrypSol`, win32: `win${suffix}-unpacked/QrypSol.exe`, linux: `linux${suffix}-unpacked/qrypsol-desktop` }[process.platform];
  return path.join(release, file);
}
const [choice] = process.argv.slice(2);
const executable = choice === '--packaged' ? findPackaged() : choice && path.resolve(choice);
if (executable && !existsSync(executable)) throw new Error(`No app at ${executable}`);
const command = executable ?? (await import('electron')).default;
const shots = process.env.SMOKE_SHOTS;
if (shots) mkdirSync(shots, { recursive: true });

const temp = mkdtempSync(path.join(tmpdir(), 'qrypsol-smoke-'));
const project = path.join(temp, 'shop');
const profile = path.join(temp, 'profile');
cpSync(FIXTURE, project, { recursive: true });

/** Starts the app and waits for the address of its debugger. */
function start() {
  const args = [...(executable ? [] : [path.join(HERE, '..')]), '--remote-debugging-port=0', `--user-data-dir=${profile}`, ...(process.platform === 'linux' && process.env.CI ? ['--no-sandbox'] : [])];
  const app = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  const address = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`The app did not start:\n${output}`)), 30_000);
    const read = (chunk) => {
      output += chunk;
      const match = /DevTools listening on (ws:\S+)/.exec(output);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    };
    app.stdout.on('data', read);
    app.stderr.on('data', read);
    app.on('exit', (code) => reject(new Error(`The app ended with ${code}:\n${output}`)));
  });
  return { app, address, output: () => output };
}

const { app, address, output } = start();
let browser;
try {
  browser = await chromium.connectOverCDP(await address);
  const [context] = browser.contexts();
  const page = context.pages()[0] ?? (await context.waitForEvent('page'));
  const problems = [];
  page.on('pageerror', (error) => problems.push(String(error)));
  page.on('console', (message) => ['error', 'warning'].includes(message.type()) && problems.push(message.text()));
  const shoot = async (name) => shots && page.screenshot({ path: path.join(shots, `${name}.png`) });
  const open = (name) => page.getByRole('navigation').getByRole('button', { name }).click();
  const main = page.getByRole('main');

  // The interface
  await page.getByRole('heading', { name: 'Scan a project' }).waitFor();
  assert.equal(page.url(), 'app://qrypsol/index.html');
  assert.deepEqual(await page.getByRole('navigation').getByRole('button').allInnerTexts(), VIEWS);
  await shoot('1-start');

  // The sandbox
  const world = await page.evaluate(async () => ({
    methods: Object.keys(window.qrypsol).sort(),
    node: [typeof require, typeof process, typeof module, typeof Buffer],
    popup: window.open('https://example.com') === null,
    network: await fetch('https://example.com').then(() => 'open', () => 'blocked'),
    evaluation: await new Promise((resolve) => {
      const script = document.createElement('script');
      script.textContent = 'window.inline = 1';
      document.body.append(script);
      script.remove();
      resolve(window.inline === undefined ? 'blocked' : 'open');
    }),
    foreign: await window.qrypsol.scan('/etc').then(() => 'open', () => 'blocked'),
  }));
  assert.deepEqual(world, { methods: METHODS, node: ['undefined', 'undefined', 'undefined', 'undefined'], popup: true, network: 'blocked', evaluation: 'blocked', foreign: 'blocked' });
  // Those attempts were meant to fail, and the page says so on its console.
  problems.length = 0;

  // A dropped folder
  const session = await context.newCDPSession(page);
  const data = { items: [], files: [project], dragOperationsMask: 1 };
  for (const type of ['dragEnter', 'dragOver', 'drop']) await session.send('Input.dispatchDragEvent', { type, x: 700, y: 400, data });
  await page.getByRole('heading', { name: 'shop' }).waitFor({ timeout: 30_000 });
  await page.getByRole('img', { name: /^Security hygiene: grade [A-F]/ }).waitFor();
  await page.getByRole('img', { name: /^Quantum readiness: grade [A-F]/ }).waitFor();
  await shoot('2-scan');

  const search = page.getByRole('searchbox', { name: 'Search findings' });
  await search.fill('dockerfile root');
  await page.getByRole('status').filter({ hasText: / of \d+$/ }).waitFor();
  await search.fill('');
  await page.getByRole('button', { name: /^Critical \d+$/ }).click();
  const row = main.getByRole('button', { name: /^Critical / }).filter({ hasNotText: /^Critical \d+$/ }).first();
  await row.click();
  await main.getByLabel(/^Code around line/).first().waitFor();
  await main.getByRole('button', { name: 'Copy Claude/Cursor fix prompt' }).waitFor();
  await row.scrollIntoViewIfNeeded();
  await shoot('3-finding');
  await page.getByRole('tab', { name: /^Cryptography/ }).click();
  await main.getByRole('columnheader', { name: 'Algorithm' }).waitFor();
  await shoot('4-cryptography');
  await page.getByRole('tab', { name: /^Crypto packages/ }).click();
  await main.getByRole('columnheader', { name: 'Package' }).waitFor();

  // The other checks
  await open('Infrastructure');
  await main.getByRole('button', { name: 'Check shop' }).click();
  await main.getByRole('checkbox').first().check();
  await main.getByText(/^1 of \d+ fixes ticked off/).waitFor();
  await shoot('5-infrastructure');
  await open('Dependencies');
  await main.getByRole('button', { name: 'Check shop' }).click();
  await main.getByRole('heading', { name: 'Cryptographic packages' }).waitFor();
  await shoot('6-dependencies');
  await open('Live server');
  await main.getByRole('textbox', { name: 'Address' }).fill(process.env.SMOKE_URL ?? 'https://127.0.0.1:1');
  await main.getByRole('button', { name: 'Check server' }).click();
  if (process.env.SMOKE_URL) await main.getByRole('heading', { name: 'Security headers' }).waitFor({ timeout: 15_000 });
  else await main.getByRole('alert').waitFor({ timeout: 15_000 });
  await shoot('7-live');

  // History, and a new problem in a watched folder
  await open('History and watch');
  await main.getByRole('cell', { name: /^Today/ }).waitFor();
  await main.getByRole('switch').click();
  await main.getByRole('heading', { name: 'Watching shop' }).waitFor({ timeout: 15_000 });
  await new Promise((resolve) => setTimeout(resolve, 500));
  writeFileSync(path.join(project, 'new.js'), "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n");
  await main.getByText('new.js:2').waitFor({ timeout: 15_000 });
  await shoot('8-history');

  // A second start hands over to the app that runs already
  const second = start();
  second.address.catch(() => undefined);
  assert.equal(await new Promise((resolve) => second.app.once('exit', resolve)), 0);
  await main.getByRole('switch').click();
  await main.getByRole('heading', { name: 'Watch a folder' }).waitFor();

  // Nothing that was found may be stored or shown in full
  const text = await page.evaluate(() => document.documentElement.outerHTML);
  const walk = (folder) => readdirSync(folder, { withFileTypes: true }).flatMap((entry) => (entry.isDirectory() ? walk(path.join(folder, entry.name)) : entry.isFile() ? [path.join(folder, entry.name)] : []));
  const secrets = new Set(walk(FIXTURE).flatMap((file) => readFileSync(file, 'utf8').match(/\b(?:ghp_|sk_live_|AKIA)\w{12,}/g) ?? []));
  assert.ok(secrets.size >= 3);
  const stored = walk(profile).filter((file) => statSync(file).size < 50_000_000);
  assert.ok(existsSync(path.join(profile, 'history.json')));
  for (const secret of secrets) {
    assert.ok(!text.includes(secret) && !output().includes(secret), 'A secret reached the interface or the log');
    for (const file of stored) assert.ok(!readFileSync(file).includes(secret), `A secret was stored in ${path.relative(profile, file)}`);
  }
  assert.deepEqual(problems, []);
  console.log(`The app works${executable ? ` (${executable})` : ''}.`);
} catch (error) {
  console.error(error);
  console.error(output());
  process.exitCode = 1;
} finally {
  await browser?.close().catch(() => undefined);
  if (app.exitCode === null) {
    const ended = new Promise((resolve) => app.once('exit', resolve));
    app.kill();
    await ended;
  }
  rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
