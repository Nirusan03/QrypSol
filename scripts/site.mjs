// Builds the website in docs/ from the sources in site/. Run it with "npm run site".
// Texts about findings, the command reference and all terminal output come from the program itself.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { COMMANDS } from '../site/commands.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI = path.join(ROOT, 'dist/cli.js');
const APP = path.join(ROOT, 'test-fixtures/vulnerable-app');
const REPOSITORY = 'https://github.com/Nirusan03/QrypSol';
const { version } = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

/** The pages in the order of the menu. `label` is the short name there. */
export const PAGES = [
  { file: 'index.html', label: 'Home', scripts: ['copy.js', 'landing.js'], layout: 'landing' },
  { file: 'start.html', label: 'Your first scan', scripts: ['copy.js'], layout: 'docs' },
  { file: 'commands.html', label: 'npm and commands', scripts: ['copy.js'], layout: 'docs' },
  { file: 'explain.html', label: 'Explain a finding', scripts: ['copy.js', 'explain.js'], layout: 'docs' },
  { file: 'report.html', label: 'Read the report', scripts: ['copy.js'], layout: 'docs' },
  { file: 'desktop.html', label: 'Desktop app', scripts: ['copy.js'], layout: 'docs' },
  { file: 'automate.html', label: 'Git, CI and AI agents', scripts: ['copy.js'], layout: 'docs' },
  { file: 'playground.html', label: 'Playground', scripts: [], layout: 'playground' },
];
const MENU = [['start.html', 'Get started'], ['commands.html', 'Commands'], ['explain.html', 'Explain'], ['desktop.html', 'Desktop app'], ['playground.html', 'Playground']];

const source = (name) => readFileSync(path.join(ROOT, 'site', name), 'utf8');
const escape = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// ------------------------------------------------------------------ terminal output

/** Turns terminal colours into spans that never cross a line, so a page can print line by line. */
function toHtml(output, tones) {
  const byRgb = new Map(Object.entries(tones).map(([name, hex]) => [[1, 3, 5].map((at) => Number.parseInt(hex.slice(at, at + 2), 16)).join(';'), name]));
  let styles = new Set();
  let color = '';
  let badge = '';
  const convert = (line) => {
    const spans = [];
    for (const part of line.split(/(\x1b\[[\d;]*m)/)) {
      const code = /^\x1b\[([\d;]*)m$/.exec(part)?.[1];
      if (code === undefined) {
        const name = part.trim() ? [...styles, badge || color].filter(Boolean).join(' ') : '';
        if (spans.at(-1)?.name === name) spans.at(-1).text += part;
        else if (part) spans.push({ name, text: part });
        continue;
      }
      if (code === '0' || code === '22') styles = new Set();
      if (code === '0' || code === '39') color = '';
      if (code === '0' || code === '49') badge = '';
      if (code === '1') styles.add('b');
      if (code === '2') styles.add('d');
      if (code.startsWith('38;2;')) color = byRgb.get(code.slice(5)) ?? '';
      if (code.startsWith('48;2;')) badge = 'badge';
    }
    return spans.map(({ name, text }) => (name ? `<i class="${name}">${escape(text)}</i>` : escape(text))).join('');
  };
  return output.split('\n').map(convert).join('\n');
}

const ENV = { ...process.env, FORCE_COLOR: '3', NO_COLOR: undefined, COLUMNS: '100', TERM: 'xterm-256color', COLORTERM: 'truecolor', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', npm_command: '' };
/** What a command prints. A check that fails on purpose ends with an exit code, which does not matter here. */
const run = (command, args, cwd, env = {}) =>
  new Promise((resolve, reject) => {
    execFile(command, args, { cwd, encoding: 'utf8', env: { ...ENV, ...env } }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') reject(error);
      else resolve(`${stdout}${stderr}`);
    });
  });
/** Everything after the banner, which the pages show as their logo. */
const body = (text) => text.replace(/^\s*.*Runs on this machine\..*\n/, '').replace(/^\n+/, '').trimEnd();
const cli = async (args, cwd, env) => body((await run(process.execPath, [CLI, ...args], cwd, env)).replace(/^.*Scanning.*\n/, ''));
/** The first `count` blocks that start with a severity symbol. */
function firstFindings(output, count) {
  const starts = [...output.matchAll(/^(?:\x1b\[[\d;]*m)*[■▲◆○] /gm)].map(({ index }) => index);
  return output.slice(0, starts[count] ?? output.length).trimEnd();
}

/** Runs the commands on the vulnerable app and on a small repository, and returns what they print. */
export async function demos() {
  const { TERMINAL } = await import(pathToFileURL(path.join(ROOT, 'dist/ui/theme.js')).href);
  const folder = () => mkdtempSync(path.join(os.tmpdir(), 'qrypsol-site-'));
  const [repository, copy, state, small, old] = [folder(), folder(), folder(), folder(), folder()];
  // Scanned in a copy, so the reports land next to the code. A path to another folder would change the
  // layout of the output with the length of the path, which differs between computers.
  const app = path.join(copy, path.basename(APP));
  cpSync(APP, app, { recursive: true });

  const scan = async () => (await cli(['scan', '.', '--fail-on', 'critical'], app, { npm_command: 'exec' })).replace(/(?:xdg-open|start "") (?=qrypsol)/, 'open ');
  const commits = async () => {
    const git = (...args) => run('git', ['-c', 'user.name=demo', '-c', 'user.email=demo@example.com', ...args], repository);
    const save = (text) => writeFileSync(path.join(repository, 'pay.js'), text);
    await git('init', '--quiet', '--initial-branch=main');
    save("import crypto from 'node:crypto';\n");
    await git('add', '--all');
    await git('commit', '--quiet', '--message', 'Start');
    await run(process.execPath, [CLI, 'guard', 'install'], repository);
    // Joined here, so this file does not contain something that looks like a live key.
    const key = ['sk', 'live', 'a8Kd72mVx91LpQz40TnB'].join('_');
    save(`import crypto from 'node:crypto';\nexport const sign = crypto.createSign('RSA-SHA256');\nconst stripe = new Stripe('${key}');\n`);
    const diff = (await cli(['diff', '--fail-on', 'high'], repository)).replace(/(?<![0-9a-f])[0-9a-f]{10}(?![0-9a-f])/, '1f0c9a47d2');
    await git('add', '--all');
    return { diff, guard: (await git('commit', '--message', 'Add payments')).trim() };
  };
  /** A repository with a key that was deleted. Names and dates are fixed, so the IDs of the commits are too. */
  const history = async () => {
    const shop = path.join(old, 'shop');
    mkdirSync(shop);
    const commit = async (date, message, text) => {
      writeFileSync(path.join(shop, 'pay.js'), text);
      await run('git', ['add', '--all'], shop);
      const person = { NAME: 'Sam', EMAIL: 'sam@example.com', DATE: `${date}T09:00:00+00:00` };
      await run('git', ['commit', '--quiet', '--message', message], shop, Object.fromEntries(['AUTHOR', 'COMMITTER'].flatMap((role) => Object.entries(person).map(([name, value]) => [`GIT_${role}_${name}`, value]))));
    };
    await run('git', ['init', '--quiet', '--initial-branch=main'], shop);
    await commit('2026-03-02', 'Add payments', `const stripe = new Stripe('${['sk', 'live', 'a8Kd72mVx91LpQz40TnB'].join('_')}');\n`);
    await commit('2026-03-03', 'Move the key', 'const stripe = new Stripe(process.env.STRIPE_KEY);\n');
    const found = await cli(['history'], shop);
    await cli(['attest', '.', '--generate-key', '../qrypsol-key.pem'], shop);
    // Time and keys are new in every run.
    const fixed = (text) => text.replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, '2026-03-03T09:05:00.000Z').replace(/(sha256:)[0-9a-f]{16}/g, '$15d1c0a9be7f34268').replace(/(sha256 )[0-9a-f]{16}/g, '$1c27f91e08a6b3d54');
    const attest = fixed(await cli(['attest', '.', '--key', '../qrypsol-key.pem'], shop));
    const verify = fixed(await cli(['verify', 'qrypsol-attestation.json', '--key', 'qrypsol-attestation.pub.pem'], shop));
    return { history: found, attest, verify };
  };
  const baseline = async () => (await cli(['baseline', 'create', '.', '--output', path.join(state, '.qrypsol-baseline.json')], APP)).replaceAll(`${state}/`, '');
  const fix = async () => {
    writeFileSync(path.join(small, 'cache.ts'), "import { createHash } from 'node:crypto';\n\nexport const cacheKey = (body: string) => createHash('md5').update(body).digest('hex');\n");
    writeFileSync(path.join(small, 'nginx.conf'), 'server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n');
    const output = await cli(['fix', '.', '--apply'], small);
    // Up to the scorecard. The notes and the place of the backup follow.
    return output.slice(0, output.search(/\n.*Notes/)).trimEnd();
  };
  try {
    const [scanned, { diff, guard }, recorded, harden, deps, explain, fixed, agents, repositories] = await Promise.all([
      scan(),
      commits(),
      baseline(),
      cli(['harden', '.'], APP),
      cli(['deps', '.'], APP),
      cli(['explain', 'pqc/md5'], state),
      fix(),
      cli(['agent-audit', '.'], path.join(ROOT, 'test-fixtures/agent-app/vulnerable')),
      history(),
    ]);
    const plain = {
      scan: scanned,
      guard,
      diff,
      harden: firstFindings(harden, 1),
      deps: firstFindings(deps, 2),
      baseline: recorded,
      explain,
      fix: fixed,
      agents: firstFindings(agents, 1),
      ...repositories,
      // The probe needs a network, so its output is saved: qrypsol probe https://example.com > site/probe.txt
      probe: body(source('probe.txt')),
      // These change with the day and with the computer: qrypsol certs ./deploy, and qrypsol bench with Node.js 24.
      certs: body(source('certs.txt')),
      bench: body(source('bench.txt')),
    };
    return Object.fromEntries(Object.entries(plain).map(([name, output]) => [name, toHtml(output, TERMINAL)]));
  } finally {
    for (const temp of [repository, copy, state, small, old]) rmSync(temp, { recursive: true, force: true });
  }
}
/** What changes between two runs: times, and the place of today on the timeline. */
export const settle = (html) => html.replace(/\d+\.\d\ds\b/g, '0.00s').replace(/^.*[●┼].*▶.*$\n.*$/gm, 'timeline');

// ------------------------------------------------------------------ command reference

/** Reads one `--help` page. */
function parseHelp(text) {
  const [, ...blocks] = body(text).split(/^(?=\S)/m);
  const lines = body(text).split('\n');
  const usage = /^Usage:\s+(.*)$/m.exec(text)?.[1]?.trim() ?? '';
  const about = lines.slice(lines.findIndex((line) => line.startsWith('Usage:')) + 1).join('\n').split(/^(?:Arguments|Options|Commands|Examples)$/m)[0].replace(/\s+/g, ' ').trim();
  const list = (title) => {
    const block = blocks.find((part) => part.startsWith(`${title}\n`)) ?? '';
    const entries = [];
    for (const line of block.split('\n').slice(1)) {
      const start = /^ {2}(\S.*?) {2,}(\S.*)$/.exec(line);
      if (start) entries.push({ term: start[1], text: start[2] });
      else if (line.trim() && entries.length > 0) entries.at(-1).text += ` ${line.trim()}`;
    }
    return entries.filter(({ term }) => !/^(?:-h, --help|help \[command\]|-V, --version)$/.test(term));
  };
  return { usage, about, arguments: list('Arguments'), options: list('Options'), commands: list('Commands') };
}
const help = async (...args) => parseHelp((await run(process.execPath, [CLI, ...args, '--help'], ROOT)).replace(/\x1b\[[\d;]*m/g, ''));

export async function readCommands() {
  const { commands } = await help();
  return Promise.all(
    commands.map(async ({ term }) => {
      const name = term.split(' ')[0];
      const own = await help(name);
      const subcommands = await Promise.all(own.commands.map(async (sub) => ({ ...(await help(name, sub.term.split(' ')[0])), name: sub.term.split(' ')[0] })));
      return { ...own, name, subcommands };
    }),
  );
}

const sentence = (text) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.?!)]$/.test(text) ? '' : '.'}`;
/** `(default: ".")` and the choices are easier to read as sentences. */
const optionText = (text) => {
  const choices = /\s*\((?:choices: (?<choices>[^)]*?))?(?:, )?(?:default: (?<value>[^)]*))?\)$/.exec(text);
  const values = choices?.groups?.choices?.split(', ').filter((value) => value.startsWith('"')).map((value) => `<code>${escape(value.replaceAll('"', ''))}</code>`) ?? [];
  const main = escape(sentence(choices ? text.slice(0, choices.index) : text));
  const standard = choices?.groups?.value;
  return [main, values.length > 1 ? `One of ${values.join(', ')}.` : '', standard === '"."' ? 'Default: the current folder.' : standard ? `Default: ${standard.startsWith('"') || /^\d/.test(standard) ? `<code>${escape(standard.replaceAll('"', ''))}</code>` : escape(standard)}.` : ''].filter(Boolean).join(' ');
};
const optionTable = (caption, entries) =>
  entries.length === 0
    ? ''
    : `<div class="scroll"><table class="options"><thead><tr><th scope="col">${caption}</th><th scope="col">What it does</th></tr></thead><tbody>${entries.map(({ term, text }) => `<tr><th scope="row"><code>${escape(term)}</code></th><td>${optionText(text)}</td></tr>`).join('')}</tbody></table></div>`;

function commandSection(command, outputs) {
  const extra = COMMANDS[command.name];
  const usage = [command, ...command.subcommands].filter((entry) => entry === command ? command.subcommands.length === 0 : true).map((entry) => entry.usage.replace(' [options]', entry.options.length > 0 ? ' [options]' : ''));
  const examples = (extra?.examples ?? []).map(([line, note]) => `<p class="say">${note}</p>${commandLine(line)}`).join('');
  const subs = command.subcommands.length > 0 ? optionTable('Command', command.subcommands.map((sub) => ({ term: sub.usage.replace(' [options]', '').replace(/^qrypsol /, ''), text: sub.about }))) : '';
  return `<section class="command" aria-labelledby="${command.name}">
<h2 id="${command.name}"><code>${command.name}</code></h2>
<p class="lead">${extra?.title ?? escape(sentence(command.about))}</p>
${extra?.when ? `<p><strong>When you need it.</strong> ${extra.when}</p>` : ''}
<pre class="usage"><code>${usage.map(escape).join('\n')}</code></pre>
${subs}
${optionTable('Argument', [...command.arguments, ...command.subcommands.flatMap((sub) => sub.arguments)])}
${optionTable('Option', [...command.options, ...command.subcommands.flatMap((sub) => sub.options)])}
${examples ? `<h3>Examples</h3>${examples}` : ''}
${extra?.demo ? `<h3>What you see</h3>${screen(extra.demo[1], outputs[extra.demo[0]])}` : ''}
${extra?.notes ?? ''}
</section>`;
}

// ------------------------------------------------------------------ explanations

const example = (label, { file, code }) => `<figure class="file ${label.toLowerCase()}"><figcaption><strong>${label}</strong> ${escape(file)}</figcaption><pre tabindex="0"><code>${escape(code)}</code></pre></figure>`;

function topicParts({ URGENCY, ruleMeta }, topic, level) {
  const part = (title, text) => `<h${level}>${title}</h${level}><p>${escape(text)}</p>`;
  const [only] = topic.rules.length === 1 ? topic.rules : [];
  const meta = only ? ruleMeta(only) : undefined;
  return `<p class="what">${escape(topic.what)}</p>
<p class="like">${escape(topic.like)}</p>
${part('Why QrypSol shows it', topic.seen)}
${part('What can happen', topic.harm)}
${part(URGENCY[topic.urgency], topic.timing)}
${meta ? `<h${level}>How to fix it</h${level}><ol>${meta.fix.map((step) => `<li>${escape(step)}</li>`).join('')}</ol>${meta.replacement ? `<p>Move to ${escape(meta.replacement)}.</p>`.replace('..<', '.<') : ''}` : ''}
<div class="pair">${example('Before', topic.bad)}${example('After', topic.good)}</div>
${topic.fine ? part('When you can leave it', topic.fine) : ''}`;
}

/** Steps for each rule, where one topic covers several. */
const ruleList = ({ ruleMeta }, { rules }) =>
  rules.length === 1
    ? `<p class="rules">In reports: <code id="${rules[0]}">${rules[0]}</code></p>`
    : `<h4>Steps for each case</h4><div class="cases">${rules
        .map((rule) => {
          const { title, fix, replacement } = ruleMeta(rule);
          return `<details id="${rule}"><summary>${escape(title)} <code>${rule}</code></summary><ol>${fix.map((step) => `<li>${escape(step)}</li>`).join('')}</ol>${replacement ? `<p>Move to ${escape(replacement)}.</p>`.replace('..<', '.<') : ''}</details>`;
        })
        .join('')}</div>`;

function topicList(engine) {
  const { TOPICS, TOPIC_GROUPS, URGENCY, ruleMeta } = engine;
  return Object.entries(TOPIC_GROUPS)
    .map(([group, title]) => {
      const topics = TOPICS.filter((topic) => topic.group === group).map((topic) => {
        const words = [topic.id, topic.title, ...topic.rules, ...topic.rules.map((rule) => ruleMeta(rule).title), topic.what, topic.seen].join(' ').toLowerCase();
        return `<details class="topic" id="${topic.id}" data-text="${escape(words)}"><summary><span>${escape(topic.title)}</span><span class="urgency ${topic.urgency}">${URGENCY[topic.urgency]}</span></summary><div class="answer">${topicParts(engine, topic, 4)}${ruleList(engine, topic)}</div></details>`;
      });
      return `<section class="group" aria-labelledby="group-${group}"><h2 id="group-${group}">${escape(title)}</h2>${topics.join('')}</section>`;
    })
    .join('');
}
const basicList = ({ BASICS }, ids) =>
  (ids.length > 0 ? ids.map((id) => BASICS.find((basic) => basic.id === id)) : BASICS)
    .map(({ id, title, text }) => `<details class="topic" id="${id}" data-text="${escape([id, title, ...text].join(' ').toLowerCase())}"><summary><span>${escape(title)}</span></summary><div class="answer">${text.map((part) => `<p>${escape(part)}</p>`).join('')}</div></details>`)
    .join('');

// ------------------------------------------------------------------ pages

const COPY = '<button type="button" class="copy">Copy</button>';
const commandLine = (text) => `<div class="cmd"><pre tabindex="0"><code>${text}</code></pre>${COPY}</div>`;
const screen = (typed, output) => `<figure class="screen"><figcaption><code>${escape(typed)}</code></figcaption><pre tabindex="0" aria-label="Output of the command">${output}</pre></figure>`;

/** Replaces the short forms that the sources use. */
function fill(text, { engine, outputs, commands }) {
  const names = {
    version: () => version,
    major: () => version.split('.')[0],
    repo: () => REPOSITORY,
    commands: () => commands.map((command) => commandSection(command, outputs)).join('\n'),
    'command-list': () => `<div class="scroll"><table class="options"><tbody>${commands.map((command) => `<tr><th scope="row"><a href="#${command.name}"><code>${command.name}</code></a></th><td>${COMMANDS[command.name]?.title ?? escape(sentence(command.about))}</td></tr>`).join('')}</tbody></table></div>`,
    topics: () => topicList(engine),
    demo: (name) => outputs[name],
    topic: (id) => topicParts(engine, engine.TOPICS.find((topic) => topic.id === id), 4),
    basics: (ids = '') => basicList(engine, ids.split(',').filter(Boolean)),
    groups: () => Object.entries(engine.TOPIC_GROUPS).map(([id, title]) => `<li><a href="explain.html#group-${id}">${escape(title)}</a><span>${engine.TOPICS.filter(({ group }) => group === id).length}</span></li>`).join(''),
  };
  return text
    .replace(/<cmd>([^]*?)<\/cmd>/g, (_, line) => commandLine(line))
    .replace(/<file name="([^"]*)">\n?([^]*?)\n?<\/file>/g, (_, name, code) => `<figure class="file"><figcaption>${name}${COPY}</figcaption><pre tabindex="0"><code>${code}</code></pre></figure>`)
    .replace(/<output command="([^"]*)">([^]*?)<\/output>/g, (_, typed, output) => `<figure class="screen"><figcaption><code>${typed}</code></figcaption><pre tabindex="0" aria-label="Output of the command">${output}</pre></figure>`)
    .replace(/\{\{([\w-]+)(?::([\w,-]+))?\}\}/g, (all, name, value) => {
      if (!names[name]) throw new Error(`Unknown name in a page: ${all}`);
      const result = names[name](value);
      if (result === undefined) throw new Error(`Nothing to show for ${all}`);
      return result;
    });
}

const favicon = (svg) => `data:image/svg+xml,${encodeURIComponent(svg.replace('<svg ', '<svg xmlns="http://www.w3.org/2000/svg" ').replace(/ (?:class|aria-hidden)="[^"]*"/g, ''))}`;
const GITHUB = '<svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0a8 8 0 0 0-2.53 15.59c.4.07.55-.17.55-.38l-.01-1.49c-2.23.48-2.7-.95-2.7-.95-.36-.93-.89-1.17-.89-1.17-.73-.5.05-.49.05-.49.8.06 1.23.83 1.23.83.72 1.22 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.65-.89-3.65-3.95 0-.87.31-1.59.83-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.22 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48l-.01 2.2c0 .21.15.46.55.38A8 8 0 0 0 8 0Z"/></svg>';

function header(engine, file) {
  const current = (target) => (target === file ? ' aria-current="page"' : '');
  const all = PAGES.map((page) => `<a href="${page.file}"${current(page.file)}>${page.label}</a>`).join('');
  return `<header class="bar"><div class="wrap">
  <a class="brand" href="index.html"${current('index.html')}>${engine.logoSvg(28)}<span>QrypSol</span></a>
  <nav class="menu" aria-label="Main">${MENU.map(([target, label]) => `<a href="${target}"${current(target)}>${label}</a>`).join('')}</nav>
  <a class="github" href="${REPOSITORY}">${GITHUB}<span>GitHub</span></a>
  ${engine.themeSwitch}
  <details class="drawer"><summary>Menu</summary><nav aria-label="All pages">${all}<a href="${REPOSITORY}">GitHub</a></nav></details>
</div></header>`;
}

const footer = `<footer><div class="wrap">
  <span>QrypSol ${version}, MIT licence</span>
  <a href="start.html">Get started</a>
  <a href="explain.html">Explain a finding</a>
  <a href="${REPOSITORY}#readme">Full documentation</a>
  <a href="${REPOSITORY}/issues">Report a problem</a>
</div></footer>`;

/** Links to the other pages, and to the sections of this one. */
function sidebar(file, content) {
  const sections = [...content.matchAll(/<h2 id="([^"]+)"[^>]*>([^]*?)<\/h2>/g)].map(([, id, title]) => `<li><a href="#${id}">${title.replace(/<(?!\/?code)[^>]+>/g, '')}</a></li>`);
  return `<nav class="side" aria-label="Documentation"><ul>${PAGES.filter(({ layout }) => layout === 'docs')
    .map((page) => `<li><a href="${page.file}"${page.file === file ? ' aria-current="page"' : ''}>${page.label}</a>${page.file === file && sections.length > 1 ? `<ul>${sections.join('')}</ul>` : ''}</li>`)
    .join('')}</ul></nav>`;
}

function render({ file, layout, scripts }, context) {
  const { engine } = context;
  const raw = source(`pages/${file}`);
  const [, title, description, text] = /^<!--\s*title: (.*?)\n\s*description: (.*?)\s*-->\n([^]*)$/.exec(raw) ?? [];
  if (!title) throw new Error(`site/pages/${file} has to start with a title and a description`);
  const content = fill(text, context);
  const code = [engine.THEME_SCRIPT, engine.THEME_SWITCH_SCRIPT, ...scripts.map((name) => source(name))];
  const hashes = code.map((script) => `'sha256-${createHash('sha256').update(script).digest('base64')}'`).join(' ');
  const isPlayground = layout === 'playground';
  const policy = `default-src 'none'; style-src 'unsafe-inline'; script-src ${isPlayground ? "'self' " : ''}${hashes}; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'`;
  const styles = [engine.themeCss(), source('site.css'), ...(existsSync(path.join(ROOT, `site/${layout}.css`)) ? [source(`${layout}.css`)] : [])].join('\n');
  const main = layout === 'docs' ? `<div class="wrap reading">\n${sidebar(file, content)}\n<main id="main">\n${content}\n</main>\n</div>` : content;
  return `<!doctype html>
<html lang="en">
<head>
<!-- Built by "npm run site" from site/pages/${file}. Change it there. -->
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<meta name="theme-color" content="${engine.LIGHT.rail}">
<meta property="og:type" content="website">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<link rel="icon" href="${favicon(engine.logoSvg(32))}">
<style>
${styles}
</style>
<script>${code[0]}</script>
</head>
<body class="${layout}">
<a class="skip" href="#main">Skip to content</a>
${header(engine, file)}
${main}
${footer}
<p class="sr" id="status" role="status"></p>
${isPlayground ? '<script src="playground.js"></script>\n' : ''}${code.slice(1).map((script) => `<script>${script}</script>`).join('\n')}
</body>
</html>
`;
}

/** Every page, as file name and HTML. */
export async function build() {
  const load = (file) => import(pathToFileURL(path.join(ROOT, 'dist', file)).href);
  const [theme, explain, catalog, html, assets] = await Promise.all(['ui/theme.js', 'explain/index.js', 'engine/rules/catalog.js', 'reporters/html.js', 'reporters/html-assets.js'].map(load));
  const engine = { ...theme, ...explain, ruleMeta: catalog.ruleMeta, themeSwitch: html.themeSwitch, THEME_SCRIPT: assets.THEME_SCRIPT, THEME_SWITCH_SCRIPT: assets.THEME_SWITCH_SCRIPT };
  const [outputs, commands] = await Promise.all([demos(), readCommands()]);
  const context = { engine, outputs, commands };
  return Object.fromEntries(PAGES.map((page) => [page.file, render(page, context)]));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const pages = await build();
  for (const [file, page] of Object.entries(pages)) writeFileSync(path.join(ROOT, 'docs', file), page);
  console.log(`Updated ${Object.keys(pages).length} pages in docs`);
}
