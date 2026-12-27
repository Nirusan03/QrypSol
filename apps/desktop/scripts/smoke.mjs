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
const VIEWS = ['Open a project', 'Overview', 'Findings', 'Cryptography', 'Infrastructure', 'Packages', 'Server check', 'Watch folder', 'History', 'Learn'];
const METHODS = ['auditDependencies', 'cancel', 'chooseFolder', 'chooseZip', 'clearHistory', 'copyPlan', 'copyPrompt', 'exportReport', 'getSettings', 'getWatch', 'harden', 'listHistory', 'onCommand', 'onProgress', 'onWatch', 'openLink', 'openSample', 'probe', 'removeHistory', 'scan', 'setGuideDone', 'setTheme', 'startWatch', 'stopWatch', 'useDropped'];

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
async function stop() {
  await browser?.close().catch(() => undefined);
  if (app.exitCode !== null || app.signalCode !== null) return;
  const ended = new Promise((resolve) => app.once('exit', resolve));
  app.kill();
  await ended;
}
/** Windows keeps files of the browser locked until its last process has ended, which is a moment after the app. */
async function readClosed(file) {
  for (let attempt = 1; ; attempt++) {
    try {
      return readFileSync(file);
    } catch (error) {
      if (error.code !== 'EBUSY' || attempt === 50) throw error;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
}
try {
  browser = await chromium.connectOverCDP(await address);
  const [context] = browser.contexts();
  const page = context.pages()[0] ?? (await context.waitForEvent('page'));
  // Playwright pretends that the system is light. The app has to decide that itself.
  await page.emulateMedia({ colorScheme: null });
  page.setDefaultTimeout(10_000);
  const problems = [];
  page.on('pageerror', (error) => problems.push(String(error)));
  page.on('console', (message) => ['error', 'warning'].includes(message.type()) && problems.push(message.text()));
  let theme = 'light';
  const shoot = async (name) => {
    if (!shots) return;
    // Colours change with a short delay, because the main process tells Chromium.
    await page.waitForTimeout(250);
    await page.screenshot({ path: path.join(shots, `${name}-${theme}.png`) });
  };
  const open = (name) => page.getByRole('navigation', { name: 'Views' }).getByRole('button', { name, exact: false }).first().click();
  const main = page.getByRole('main');
  const guide = page.getByRole('dialog');

  // The first start, with the guide and its example project
  await page.getByRole('heading', { name: 'Welcome to QrypSol' }).waitFor();
  assert.equal(page.url(), 'app://qrypsol/index.html');
  await page.getByRole('radio', { name: 'Light' }).click();
  await page.waitForFunction(() => matchMedia('(prefers-color-scheme: light)').matches);
  await shoot('01-welcome');
  await page.getByRole('radio', { name: 'Dark' }).click();
  await page.waitForFunction(() => matchMedia('(prefers-color-scheme: dark)').matches);
  theme = 'dark';
  await shoot('01-welcome');
  await page.getByRole('radio', { name: 'Light' }).click();
  await page.waitForFunction(() => matchMedia('(prefers-color-scheme: light)').matches);
  theme = 'light';
  await page.getByRole('button', { name: 'Show me with an example' }).click();
  for (const [index, title] of ['Two grades', 'The end dates', 'What to do first', 'Every problem in one list', 'The explanation', 'Let an AI agent help', 'Now your own project'].entries()) {
    await guide.getByRole('heading', { name: title }).waitFor({ timeout: 30_000 });
    assert.equal(await page.locator('.spot').count(), 1, title);
    await shoot(`02-guide-${index + 1}`);
    await guide.getByRole('button', { name: /^(Next|Finish)$/ }).click();
  }
  await guide.waitFor({ state: 'detached' });
  assert.deepEqual(await page.getByRole('navigation', { name: 'Views' }).getByRole('button').evaluateAll((buttons) => buttons.map((button) => button.querySelector('span')?.textContent)), VIEWS);

  // Pictures of the example project for the website
  if (shots) {
    await open('Overview');
    for (theme of ['dark', 'light']) {
      await page.evaluate((name) => window.qrypsol.setTheme(name), theme);
      await page.waitForFunction((name) => matchMedia(`(prefers-color-scheme: ${name})`).matches, theme);
      await shoot('00-example');
    }
  }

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
  await page.getByRole('heading', { name: 'shop', exact: true }).waitFor({ timeout: 30_000 });
  await page.getByRole('img', { name: /^Security hygiene: grade [A-F]/ }).waitFor();
  await page.getByRole('img', { name: /^Quantum readiness: grade [A-F]/ }).waitFor();
  await shoot('03-overview');

  // From the overview to a finding
  await main.getByRole('button', { name: /^Show how to fix it: / }).first().click();
  await main.getByLabel(/^Code around line/).waitFor();
  await main.getByRole('heading', { name: 'In plain words' }).waitFor();
  await main.getByRole('button', { name: 'Copy fix prompt' }).waitFor();
  await shoot('04-findings');
  const search = page.getByRole('searchbox', { name: 'Search findings' });
  await search.fill('server.ts rsa');
  await main.getByRole('status').filter({ hasText: / of \d+$/ }).waitFor();
  await search.fill('');
  await page.getByRole('button', { name: /^Critical \d+$/ }).click();
  const options = main.getByRole('listbox', { name: 'Findings' }).getByRole('option');
  await options.first().focus();
  await page.keyboard.press('ArrowDown');
  assert.equal(await options.nth(1).getAttribute('aria-selected'), 'true');
  await open('Cryptography');
  await main.getByRole('columnheader', { name: 'Algorithm' }).waitFor();
  await shoot('05-cryptography');

  // The other checks have started by themselves
  await open('Infrastructure');
  await main.getByRole('checkbox', { name: 'I have fixed this' }).check();
  await main.getByText(/^1 of \d+ fixes ticked off/).waitFor();
  await shoot('06-infrastructure');
  await open('Packages');
  await main.getByRole('tab', { name: /^All cryptography packages/ }).click();
  await main.getByRole('columnheader', { name: 'Package' }).waitFor();
  await shoot('07-packages');
  await open('Server check');
  await main.getByRole('textbox', { name: 'Address' }).fill(process.env.SMOKE_URL ?? 'https://127.0.0.1:1');
  await main.getByRole('button', { name: 'Check server' }).click();
  if (process.env.SMOKE_URL) await main.getByRole('heading', { name: 'Security headers' }).waitFor({ timeout: 15_000 });
  else await main.getByRole('alert').waitFor({ timeout: 15_000 });
  await shoot('08-server');

  // A new problem in a watched folder
  await open('Watch folder');
  await main.getByRole('switch').click();
  await main.getByRole('heading', { name: 'Watching shop' }).waitFor({ timeout: 15_000 });
  await new Promise((resolve) => setTimeout(resolve, 500));
  writeFileSync(path.join(project, 'new.js'), "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n");
  await main.getByText('new.js:2').waitFor({ timeout: 15_000 });
  await shoot('09-watch');

  // The history has the project, and not the example of the guide
  await open('History');
  await main.getByRole('cell', { name: /^Today/ }).waitFor();
  assert.deepEqual(await main.getByRole('article').getByRole('heading').allInnerTexts(), ['shop']);
  await shoot('10-history');
  await open('Learn');
  await main.getByRole('searchbox', { name: 'Search the explanations' }).fill('jwt');
  await main.getByRole('heading', { name: /^Login tokens/ }).waitFor();
  await shoot('11-learn');
  await page.getByRole('button', { name: 'Settings', exact: true }).click();
  await main.getByRole('heading', { name: /^QrypSol \d/ }).waitFor();
  await shoot('12-settings');
  await open('Open a project');
  await main.getByRole('heading', { name: 'Scanned before' }).waitFor();
  await shoot('13-home');
  if (shots) {
    await page.evaluate(() => window.qrypsol.setTheme('dark'));
    await page.waitForFunction(() => matchMedia('(prefers-color-scheme: dark)').matches);
    theme = 'dark';
    for (const [name, picture] of [['Open a project', '13-home'], ['Overview', '03-overview'], ['Findings', '04-findings'], ['Infrastructure', '06-infrastructure'], ['Learn', '11-learn']]) {
      await open(name);
      await shoot(picture);
    }
  }
  await open('Watch folder');

  // Nothing is cut off in the smallest window
  await page.setViewportSize({ width: 940, height: 680 });
  for (const name of VIEWS) {
    await open(name);
    const wide = await main.evaluate((box) => [box, ...box.querySelectorAll('*')].filter((item) => ['auto', 'scroll'].includes(getComputedStyle(item).overflowY) && !item.matches('pre') && item.scrollWidth > item.clientWidth + 1).map((item) => item.className));
    assert.deepEqual(wide, [], `${name} is wider than the window`);
    if (['Overview', 'Findings', 'Cryptography'].includes(name)) await shoot(`20-small-${name.toLowerCase()}`);
  }
  await open('Watch folder');

  // A second start hands over to the app that runs already
  const second = start();
  second.address.catch(() => undefined);
  assert.equal(await new Promise((resolve) => second.app.once('exit', resolve)), 0);
  await main.getByRole('switch').click();
  await main.getByRole('heading', { name: 'Watch a folder while you work' }).waitFor();

  // Nothing that was found may be stored or shown in full
  const text = await page.evaluate(() => document.documentElement.outerHTML);
  const walk = (folder) => readdirSync(folder, { withFileTypes: true }).flatMap((entry) => (entry.isDirectory() ? walk(path.join(folder, entry.name)) : entry.isFile() ? [path.join(folder, entry.name)] : []));
  const secrets = new Set(walk(FIXTURE).flatMap((file) => readFileSync(file, 'utf8').match(/\b(?:ghp_|sk_live_|AKIA)\w{12,}/g) ?? []));
  assert.ok(secrets.size >= 3);
  assert.deepEqual(problems, []);
  // The files are complete, and can be read on Windows, only when the app has ended.
  await stop();
  const stored = walk(profile).filter((file) => statSync(file).size < 50_000_000);
  assert.ok(existsSync(path.join(profile, 'history.json')) && JSON.parse(readFileSync(path.join(profile, 'settings.json'), 'utf8')).guideDone);
  for (const secret of secrets) assert.ok(!text.includes(secret) && !output().includes(secret), 'A secret reached the interface or the log');
  for (const file of stored) {
    const content = await readClosed(file);
    for (const secret of secrets) assert.ok(!content.includes(secret), `A secret was stored in ${path.relative(profile, file)}`);
  }
  console.log(`The app works${executable ? ` (${executable})` : ''}.`);
} catch (error) {
  console.error(error);
  console.error(output());
  process.exitCode = 1;
} finally {
  await stop();
  rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
