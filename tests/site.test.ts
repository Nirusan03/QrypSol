import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { demoIn, demos } from '../scripts/site.mjs';
import { scan } from '../src/engine/index.js';
import { TOOLS } from '../src/mcp/tools.js';
import { scanText } from './helpers.js';

const page = readFileSync(new URL('../docs/index.html', import.meta.url), 'utf8');
const text = (html: string): string => html.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

describe('landing page', () => {
  it('loads nothing from anywhere', () => {
    const sources = [...page.matchAll(/<(?:script|img|iframe|video|source|link)\b[^>]*?\b(?:src|href)=["']([^"']+)/g)].map((match) => match[1] ?? '');
    expect(sources.every((source) => source.startsWith('data:'))).toBe(true);
    expect(page).not.toMatch(/@import|url\(\s*["']?(?:https?:)?\/\/|\bfetch\(|XMLHttpRequest|sendBeacon/);
    expect(page).toContain("default-src 'none'");
  });

  it('shows the command and links to the repository', () => {
    expect(page).toContain('npx qrypsol scan . --open');
    expect(page).toContain('href="https://github.com/Nirusan03/QrypSol"');
  });

  it('has a target for every link and script reference inside the page', () => {
    const ids = new Set([...page.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
    const references = [...page.matchAll(/(?:href="#|aria-controls="|aria-labelledby="|data-copy="|for="|\$\(')([\w-]+)["']/g)].map((match) => match[1]);
    expect(references.length).toBeGreaterThan(20);
    for (const id of references) expect(ids, id).toContain(id);
  });

  it('names what the scanner finds in each code example', () => {
    const files: Record<string, string> = { TypeScript: 'a.ts', Python: 'a.py', Go: 'a.go', Java: 'A.java', Kotlin: 'A.kt', Rust: 'a.rs', PHP: 'a.php', Ruby: 'a.rb' };
    const rows = [...page.matchAll(/<th scope="row">(\w+)<\/th><td><code>(.+?)<\/code><\/td><td>(.+?)<\/td>/g)];
    expect(rows).toHaveLength(8);
    for (const [, language = '', code = '', found = ''] of rows) {
      const source = { TypeScript: `import { createECDH } from 'node:crypto';\n${text(code)};`, PHP: `<?php ${text(code)};` }[language] ?? text(code);
      const subjects = scanText(files[language] as string, source).findings.map(({ subject }) => subject?.replace('EC key', 'EC'));
      expect(subjects, language).toContain(found);
    }
  });

  it('counts the fixture like the scanner does', async () => {
    const { findings } = await scan('test-fixtures/vulnerable-app');
    const critical = findings.filter(({ severity }) => severity === 'CRITICAL').length;
    const shown = text(demoIn(page, 'scan') ?? '');
    const listed = shown.split('\n').filter((line) => /^│ (?:CRITICAL|HIGH|MEDIUM|LOW) +│ .*:\d+ +│$/.test(line)).length;
    expect(listed).toBeGreaterThan(0);
    expect(shown).toContain(`${critical} findings are critical`);
    expect(shown).toContain(`${findings.length - listed} more in the reports below`);
  });

  it.runIf(existsSync('dist/cli.js'))('shows the current output of the commands', () => {
    const settle = (html = ''): string => html.replace(/\d+\.\d+s/g, '0.00s');
    const current = demos();
    for (const [name, html] of Object.entries(current)) expect(settle(demoIn(page, name)), `Run "npm run site" to update ${name}`).toBe(settle(html));
  });
});

describe('README', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');

  it('shows the current numbers for the fixture', async () => {
    const plain = text(demoIn(page, 'scan') ?? '');
    const table = plain.split('\n').filter((line) => /^│ (?:CRITICAL|HIGH|MEDIUM|LOW) +│ +\d/.test(line));
    expect(table).toHaveLength(4);
    for (const line of [...table, plain.split('\n').find((row) => row.startsWith('Algorithms found')) ?? '-']) expect(readme).toContain(line);
    const { coverage } = await scan('test-fixtures/vulnerable-app');
    expect(readme).toContain(`Scanned vulnerable-app (${coverage.filesScanned} files`);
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
    expect(commands.sort()).toEqual(['baseline', 'deps', 'diff', 'fix', 'guard', 'harden', 'mcp', 'probe', 'scan', 'scan-workspace']);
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
    for (const file of ['README.md', 'docs/index.html', '.github/workflows/qrypsol.yml']) {
      const used = [...read(file).matchAll(/Nirusan03\/QrypSol@v(\d+)/g)].map(([, number]) => number);
      expect(used.length, file).toBeGreaterThan(0);
      expect(new Set(used), file).toEqual(new Set([major]));
    }
    expect(version('extensions/vscode-qrypsol/package.json')).toBe(version('package.json'));
    expect(read('docs/playground.js')).toContain(`QrypSol ${version('package.json')},`);
  });

  it('keep Electron out of the command line tool', () => {
    const { dependencies, optionalDependencies, devDependencies } = JSON.parse(read('package.json')) as Record<string, Record<string, string>>;
    expect(Object.keys({ ...dependencies, ...optionalDependencies, ...devDependencies }).filter((name) => /electron|react|vite$/.test(name))).toEqual([]);
  });
});
