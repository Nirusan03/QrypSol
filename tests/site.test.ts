import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { type HTMLElement, type HTMLInputElement, Window } from 'happy-dom';
import { describe, expect, it } from 'vitest';
import { build, PAGES, readCommands, settle } from '../scripts/site.mjs';
import { scan } from '../src/engine/index.js';
import { RULES } from '../src/engine/rules/catalog.js';
import { BASICS, TOPICS } from '../src/explain/index.js';
import { TOOLS } from '../src/mcp/tools.js';
import { scanText } from './helpers.js';

const pages = Object.fromEntries(PAGES.map(({ file }) => [file, readFileSync(new URL(`../docs/${file}`, import.meta.url), 'utf8')]));
const home = pages['index.html'] as string;
const text = (html: string): string => html.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
const idsOf = (page = ''): Set<string> => new Set([...page.matchAll(/\bid="([^"]+)"/g)].map(([, id = '']) => id));
/** The text of one terminal on the home page. */
const demo = (name: string): string => text(new RegExp(`<pre[^>]* id="out-${name}"[^>]*>([^]*?)</pre>`).exec(home)?.[1] ?? '');

describe.each(PAGES.map(({ file }) => file))('%s', (file) => {
  const page = pages[file] as string;

  it('loads nothing from another server', () => {
    const sources = [...page.matchAll(/<(?:script|img|iframe|video|source|link)\b[^>]*?\b(?:src|href)=["']([^"']+)/g)].map(([, source = '']) => source);
    for (const source of sources) expect(source).toMatch(/^(?:data:|img\/[\w-]+\.webp$|playground\.js$)/);
    expect(page).not.toMatch(/@import|url\(\s*["']?(?:https?:)?\/\/|\bfetch\(|XMLHttpRequest|sendBeacon/);
    const policy = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(page)?.[1] ?? '';
    for (const rule of ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"]) expect(policy).toContain(rule);
    expect(/script-src ([^;]*)/.exec(policy)?.[1]).not.toMatch(/unsafe|http/);
  });

  it('says nothing about the computer that built it', () => {
    expect(page).not.toMatch(/\/Users\/|\/home\/|\/private\/|\/var\/folders|\/tmp\/|[A-Z]:\\/);
  });

  it('only links to pages, sections and pictures that exist', () => {
    const own = idsOf(page);
    for (const [, id = ''] of page.matchAll(/(?:href="#|aria-controls="|aria-labelledby="|for=")([^"]+)"/g)) expect(own, id).toContain(id);
    for (const [, target = '', , id] of page.matchAll(/href="([\w-]+\.html)(#([^"]+))?"/g)) {
      expect(Object.keys(pages)).toContain(target);
      if (id) expect(idsOf(pages[target]), `${target}#${id}`).toContain(id);
    }
    for (const [, image = ''] of page.matchAll(/src="(img\/[^"]+)"/g)) expect(existsSync(new URL(`../docs/${image}`, import.meta.url)), image).toBe(true);
    expect(own.size).toBe([...page.matchAll(/\bid="/g)].length);
  });

  it('has a title, a description, one main heading and a theme switch', () => {
    expect(/<title>(.+?)<\/title>/.exec(page)?.[1]).toContain('QrypSol');
    expect(/name="description" content="([^"]{60,240})"/.exec(page)).not.toBeNull();
    expect(page.match(/<h1\b/g)).toHaveLength(1);
    expect(page.match(/data-choose="/g)).toHaveLength(3);
    expect(page).toContain('color-scheme: light dark');
    for (const [image = ''] of page.matchAll(/<img\b[^>]*>/g)) expect(image).toMatch(/alt="[^"]{20,}"/);
  });
});

describe('home page', () => {
  it('shows the command and links to the repository', () => {
    expect(home).toContain('npx qrypsol scan . --open');
    expect(home).toContain('href="https://github.com/Nirusan03/QrypSol"');
  });

  it('names what the scanner finds in each code example', () => {
    const files: Record<string, string> = { TypeScript: 'a.ts', Python: 'a.py', Go: 'a.go', Java: 'A.java', Kotlin: 'A.kt', Rust: 'a.rs', PHP: 'a.php', Ruby: 'a.rb' };
    const rows = [...home.matchAll(/<th scope="row">(\w+)<\/th><td><code>(.+?)<\/code><\/td><td>(.+?)<\/td>/g)];
    expect(rows).toHaveLength(8);
    for (const [, language = '', code = '', found = ''] of rows) {
      const source = { TypeScript: `import { createECDH } from 'node:crypto';\n${text(code)};`, PHP: `<?php ${text(code)};` }[language] ?? text(code);
      const subjects = scanText(files[language] as string, source).findings.map(({ subject }) => subject?.replace('EC key', 'EC'));
      expect(subjects, language).toContain(found);
    }
  });

  it('counts the fixture like the scanner does', async () => {
    const { findings, coverage } = await scan('test-fixtures/vulnerable-app');
    const shown = demo('scan');
    expect(shown).toContain(`(${coverage.filesScanned} files`);
    expect(shown).toContain(`${findings.length} in total`);
    for (const severity of ['Critical', 'High', 'Medium', 'Low']) {
      const count = findings.filter((finding) => finding.severity === severity.toUpperCase()).length;
      expect(shown).toMatch(new RegExp(`${severity} +${count} `));
    }
  });
});

describe('command reference', () => {
  const page = pages['commands.html'] as string;
  const section = (name: string): string => text(new RegExp(`<section class="command" aria-labelledby="${name}">([^]*?)</section>`).exec(page)?.[1] ?? '');

  it.runIf(existsSync('dist/cli.js'))('explains every command and every option', async () => {
    const commands = await readCommands();
    expect(commands.map(({ name }) => name)).toContain('explain');
    for (const command of commands) {
      const shown = section(command.name);
      expect(shown, command.name).toContain('qrypsol');
      for (const { term, text: about } of [...command.options, ...command.arguments, ...command.subcommands.flatMap(({ options }) => options)]) {
        expect(shown, `${command.name} ${term}`).toContain(term);
        expect(about.length, term).toBeGreaterThan(5);
      }
    }
  });

  it('shows only commands and options that the program accepts', () => {
    const cli = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8');
    for (const { file } of PAGES) {
      const code = [...(pages[file] as string).matchAll(/<code>([^]*?)<\/code>/g)].map(([, content = '']) => text(content)).join('\n');
      for (const [line, name = '', options = ''] of code.matchAll(/(?:npx (?:--yes |-y )?|^)qrypsol ([a-z][\w-]*)(.*)/gm)) {
        expect(cli, line).toContain(`.command('${name}`);
        for (const [, option = ''] of options.matchAll(/ --([a-z-]+)/g)) expect(cli, line).toContain(`--${option}`);
      }
    }
  });

  it('tells how to install, update and remove it with npm', () => {
    for (const command of ['npx qrypsol scan . --open', 'npm install --global qrypsol', 'npm install --save-dev qrypsol', 'npm uninstall --global qrypsol', 'npx qrypsol@latest']) expect(text(page)).toContain(command);
  });
});

describe('explanations', () => {
  const page = pages['explain.html'] as string;

  it('has every topic, and a target for every rule', () => {
    const ids = idsOf(page);
    for (const { id } of [...TOPICS, ...BASICS]) expect(ids).toContain(id);
    for (const rule of Object.keys(RULES)) expect(ids).toContain(rule);
  });

  it('can be searched, and opens the one that a link points to', () => {
    const window = new Window({ url: 'https://example.test/explain.html#pqc/md5', settings: { enableJavaScriptEvaluation: true, suppressInsecureJavaScriptEnvironmentWarning: true } });
    window.document.write(page.replace(/<script>[^]*?<\/script>/g, ''));
    window.eval(readFileSync(new URL('../site/explain.js', import.meta.url), 'utf8'));
    const $ = (selector: string): HTMLElement => window.document.querySelector(selector) as HTMLElement;
    const search = $('#search') as HTMLInputElement;
    const visible = (): string[] => ([...window.document.querySelectorAll('.topic:not([hidden])')] as HTMLElement[]).map(({ id }) => id);
    expect($('#old-hashes').hasAttribute('open')).toBe(true);
    expect($('#rsa').hasAttribute('open')).toBe(false);

    const type = (value: string): void => {
      search.value = value;
      search.dispatchEvent(new window.Event('input'));
    };
    type('JWT');
    expect(visible()).toContain('login-tokens');
    expect(visible()).not.toContain('cors');
    expect($('#shown').textContent).toBe(`${visible().length} of ${TOPICS.length + BASICS.length} explanations`);
    type('nothing-like-this');
    expect(visible()).toEqual([]);
    expect($('#none').hidden).toBe(false);
    type('');
    expect(visible()).toHaveLength(TOPICS.length + BASICS.length);
  });
});

describe('website', () => {
  // The website is built on macOS or Linux. The output on Windows has other paths and symbols.
  it.runIf(existsSync('dist/cli.js') && process.platform !== 'win32')('is up to date. Run "npm run site" if this fails', async () => {
    const current = await build();
    // Only the lines that differ, because a page is too long for a useful message.
    const lines = (page: string): string[] => settle(page).split('\n');
    for (const [file, page] of Object.entries(current)) {
      const [saved, built] = [lines(pages[file] as string), lines(page)];
      expect(built.filter((line, at) => line !== saved[at]).slice(0, 5), file).toEqual([]);
      expect(built.length, file).toBe(saved.length);
    }
    expect(readdirSync(new URL('../docs', import.meta.url)).filter((file) => file.endsWith('.html')).sort()).toEqual(Object.keys(current).sort());
  });
});

describe('README', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');

  it('shows the current output for the fixture', () => {
    const plain = settle(demo('scan')).split('\n');
    const sample = settle(/```text\n(Scanned vulnerable-app[^]*?)```/.exec(readme)?.[1] ?? '').trimEnd().split('\n');
    expect(sample.length).toBeGreaterThan(20);
    for (const line of sample.filter((line) => line.trim() && line.trim() !== '...')) expect(plain).toContain(line);
  });

  it('has a heading for every link inside it', () => {
    const headings = new Set([...readme.matchAll(/^#+ (.+)$/gm)].map(([, heading = '']) => heading.toLowerCase().replace(/[^\w\s-]/g, '').trim().replace(/\s/g, '-')));
    const links = [...readme.matchAll(/\]\(#([^)]+)\)/g)].map(([, target]) => target);
    expect(links.length).toBeGreaterThan(4);
    for (const link of links) expect(headings, link).toContain(link);
    // The SARIF file links to this heading.
    expect(headings).toContain('what-it-detects');
  });

  it('names only options and commands that exist', () => {
    const help = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8');
    for (const [, option = ''] of readme.matchAll(/`(?:-\w, )?--([a-z-]+)/g)) {
      if (option !== 'no-verify') expect(help, option).toContain(`--${option}`);
    }
  });

  it('describes every command', () => {
    const commands = [...readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8').matchAll(/^(?:const \w+ = )?program\s*\.command\('([a-z-]+)/gm)].map(([, name = '']) => name);
    expect(commands.sort()).toEqual(['agent-audit', 'attest', 'baseline', 'bench', 'certs', 'deps', 'diff', 'explain', 'fix', 'guard', 'harden', 'history', 'mcp', 'probe', 'scan', 'scan-workspace', 'verify']);
    for (const name of commands) expect(readme, name).toMatch(new RegExp(`^### \`qrypsol ${name}\\b`, 'm'));
  });

  it('has MCP settings that work', () => {
    for (const { name } of TOOLS) expect(readme).toContain(`\`${name}\``);
    const settings = [...readme.matchAll(/```json\n(\{\n {2}"mcpServers"[^`]+)```/g)].map(([, json = '']) => JSON.parse(json) as { mcpServers: { qrypsol: { command: string; args: string[] } } });
    expect(settings.map(({ mcpServers }) => mcpServers.qrypsol)).toEqual([
      { command: 'npx', args: ['-y', 'qrypsol', 'mcp'] },
      { command: 'npx', args: ['-y', 'qrypsol', 'mcp'] },
      { command: 'node', args: ['/absolute/path/to/QrypSol/dist/cli.js', 'mcp'] },
    ]);
    for (const file of ['claude_desktop_config.json', '.cursor/mcp.json']) expect(readme).toContain(file);
  });
});

describe('versions', () => {
  const read = (file: string): string => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
  const version = (file: string): string => (JSON.parse(read(file)) as { version: string }).version;

  it('are the same everywhere', () => {
    const major = version('package.json').split('.')[0];
    for (const file of ['README.md', 'docs/automate.html', '.github/workflows/qrypsol.yml']) {
      const used = [...read(file).matchAll(/Nirusan03\/QrypSol@v(\d+)/g)].map(([, number]) => number);
      expect(used.length, file).toBeGreaterThan(0);
      expect(new Set(used), file).toEqual(new Set([major]));
    }
    expect(version('extensions/vscode-qrypsol/package.json')).toBe(version('package.json'));
    expect(version('apps/desktop/package.json')).toBe(version('package.json'));
    expect(read('docs/playground.js')).toContain(`QrypSol ${version('package.json')},`);
  });

  it('keep Electron out of the command line tool', () => {
    const { dependencies, optionalDependencies, devDependencies } = JSON.parse(read('package.json')) as Record<string, Record<string, string>>;
    expect(Object.keys({ ...dependencies, ...optionalDependencies, ...devDependencies }).filter((name) => /electron|react|vite$/.test(name))).toEqual([]);
  });
});
