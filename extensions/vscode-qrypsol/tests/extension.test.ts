import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type * as vscode from 'vscode';
import { Controller } from '../src/extension.js';
import { CodeAction, DiagnosticSeverity, editor, Range, TextDocument, Uri, window, workspace } from './vscode.js';

const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) =>\n  createHash('md5').update(s).digest('hex');\n";
// Put together here, so that no scanner takes this file for a leak.
const KEY = ['sk_', 'live_', 'a8Kd72mVx91LpQz40TnB'].join('');

let dir: string;
let controller: Controller;
beforeEach(() => {
  dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'qrypsol-vscode-')));
  editor.reset();
  controller = new Controller();
});
afterEach(() => {
  controller.dispose();
  rmSync(dir, { recursive: true, force: true });
});

const write = (files: Record<string, string>): void => {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
};
const open = (name: string): TextDocument => {
  const document = new TextDocument(Uri.file(path.join(dir, name)), readFileSync(path.join(dir, name), 'utf8'));
  workspace.textDocuments.push(document);
  return document;
};
const openFolder = (): void => {
  workspace.workspaceFolders = [{ uri: Uri.file(dir), name: 'app' }];
};
const shown = (name: string): string[] =>
  (editor.diagnostics.get(Uri.file(path.join(dir, name)).toString()) ?? []).map(({ code, range, severity }) => `${code?.value} ${range.start.line}:${range.start.character}-${range.end.character} ${DiagnosticSeverity[severity]}`);
const actions = async (document: TextDocument, line: number): Promise<CodeAction[]> =>
  (await controller.provideCodeActions(document as unknown as vscode.TextDocument, new Range(line, 0, line, 0) as unknown as vscode.Range, { diagnostics: [] } as unknown as vscode.CodeActionContext)) as unknown as CodeAction[];
const run = async (name: string, ...args: unknown[]): Promise<void> => void (await editor.commands.get(name)?.(...(args as never[])));

describe('diagnostics', () => {
  it('underlines findings by severity, on the code and not on its indentation', async () => {
    write({ 'a.js': `${MD5}const key = '${KEY}';\n`, 'mac.ts': "import { createHmac } from 'node:crypto';\ncreateHmac('md5', k);\n" });
    openFolder();
    open('a.js');
    open('mac.ts');
    await controller.start();
    expect(shown('a.js')).toEqual(['secret/stripe-live-key 3:0-43 Error', 'pqc/md5 2:2-44 Error']);
    expect(shown('mac.ts')).toEqual(['pqc/md5 1:0-21 Warning']);
    const [diagnostic] = editor.diagnostics.get(Uri.file(path.join(dir, 'a.js')).toString()) ?? [];
    expect(diagnostic?.message).not.toContain(KEY);
    expect(String(diagnostic?.code?.target)).toBe(`https://nirusan03.github.io/QrypSol/explain.html#${diagnostic?.code?.value}`);
  });

  it('checks a file outside of any folder', async () => {
    write({ 'a.js': MD5 });
    open('a.js');
    await controller.start();
    expect(shown('a.js')).toHaveLength(1);
  });

  it('updates a file when it is saved, and hides less severe findings on request', async () => {
    write({ 'a.js': MD5 });
    openFolder();
    const document = open('a.js');
    await controller.start();
    document.edit('1;\n');
    await controller.saved(document as unknown as vscode.TextDocument);
    expect(shown('a.js')).toEqual([]);
    document.edit("const o = { minVersion: 'TLSv1.2' };\n");
    editor.settings['minimumSeverity'] = 'high';
    await controller.saved(document as unknown as vscode.TextDocument);
    expect(shown('a.js')).toEqual([]);
  });

  it('follows the settings and the baseline of the project', async () => {
    write({ 'a.js': MD5, 'vendor/b.js': MD5, '.qrypsolignore': 'vendor/\n' });
    openFolder();
    open('vendor/b.js');
    await controller.start();
    expect(shown('vendor/b.js')).toEqual([]);
    expect(shown('a.js')).toHaveLength(1);
    write({ '.qrypsolrc.json': '{"disabledRuleIds":["pqc/md5"]}' });
    await controller.saved(open('.qrypsolrc.json') as unknown as vscode.TextDocument);
    expect(shown('a.js')).toEqual([]);
  });

  it('explains settings that are not valid', async () => {
    write({ 'a.js': MD5, '.qrypsolrc.json': '{"nope":1}' });
    openFolder();
    await controller.start();
    expect(editor.messages.join()).toContain('unknown setting "nope"');
  });
});

describe('quick fixes', () => {
  it('copies a prompt for the finding on this line', async () => {
    write({ 'a.js': `const key = '${KEY}';\n${MD5}` });
    openFolder();
    const document = open('a.js');
    await controller.start();
    const [copy, suppress] = await actions(document, 3);
    expect(copy?.title).toBe('QrypSol: Copy Agent Fix Prompt (MD5)');
    expect(suppress?.title).toBe('QrypSol: Suppress line with qrypsol-ignore (pqc/md5)');
    await run(copy?.command?.command as string, ...(copy?.command?.arguments ?? []));
    expect(editor.clipboard).toContain('Fix this HIGH security finding in `a.js` at line 4');
    expect(editor.clipboard).toContain("createHash('md5')");
    expect(editor.clipboard).not.toContain(KEY);
    expect(await actions(document, 1)).toEqual([]);
  });

  it('works from the command palette with the finding at the cursor', async () => {
    write({ 'a.js': MD5 });
    const document = open('a.js');
    window.activeTextEditor = { document, selection: { active: { line: 2, character: 0 } } };
    await run('qrypsol.copyFixPrompt');
    expect(editor.clipboard).toContain('MD5');
    window.activeTextEditor.selection.active = { line: 0, character: 0 };
    await run('qrypsol.copyFixPrompt');
    expect(editor.messages.at(-1)).toContain('no finding on this line');
  });

  it('inserts a suppression that hides the finding, with the line endings of the file', async () => {
    write({ 'a.js': MD5.replaceAll('\n', '\r\n') });
    openFolder();
    const document = open('a.js');
    await controller.start();
    const [, suppress] = await actions(document, 2);
    const [insert] = suppress?.edit?.inserts ?? [];
    expect(insert).toMatchObject({ text: '  // qrypsol-ignore pqc/md5\r\n', position: { line: 2, character: 0 } });
    const lines = document.getText().split('\r\n');
    lines.splice(2, 0, (insert?.text as string).trimEnd());
    document.edit(lines.join('\r\n'));
    await run('qrypsol.checkDocument', document.uri);
    expect(shown('a.js')).toEqual([]);
  });

  it('uses the text in the editor, not the last saved one', async () => {
    write({ 'a.js': MD5 });
    openFolder();
    const document = open('a.js');
    await controller.start();
    document.edit(`// new line\n${MD5}`);
    expect(await actions(document, 2)).toEqual([]);
    expect(await actions(document, 3)).toHaveLength(2);
  });

  it('says why a line in JSON cannot be suppressed', async () => {
    write({ 'package.json': '{\n  "dependencies": {\n    "node-rsa": "^1.1.0"\n  }\n}\n', 'package-lock.json': '{"packages":{"node_modules/node-rsa":{"version":"1.1.1"}}}' });
    openFolder();
    const document = open('package.json');
    await controller.start();
    const found = await actions(document, 2);
    expect(found.map(({ title }) => title)).toEqual(['QrypSol: Copy Agent Fix Prompt (node-rsa 1.1.1)', 'QrypSol: Suppress line with qrypsol-ignore (deps/quantum-vulnerable)']);
    expect(found[1]?.edit).toBeUndefined();
    expect(found[1]?.disabled?.reason).toContain('disabledRuleIds');
    await run('qrypsol.copyFixPrompt', ...(found[0]?.command?.arguments ?? []));
    expect(editor.clipboard).toContain('node-rsa 1.1.1');
  });
});

describe('status bar', () => {
  it('shows the grades of the workspace and updates them on save', async () => {
    write({ 'a.js': MD5, 'b.js': "eval(x);\n" });
    openFolder();
    const document = open('a.js');
    await controller.start();
    expect(editor.status.text).toBe('$(shield) Security C+  Quantum C+');
    expect(editor.status.tooltip).toContain('0 critical, 2 high');
    document.edit('1;\n');
    await controller.saved(document as unknown as vscode.TextDocument);
    expect(editor.status.text).toBe('$(shield) Security C+  Quantum A+');
  });

  it('waits for a scan when the user does not want one at startup', async () => {
    write({ 'a.js': MD5 });
    openFolder();
    editor.settings['scanWorkspaceOnStartup'] = false;
    await controller.start();
    expect(editor.status.text).toBe('$(shield) QrypSol');
    await run('qrypsol.scanWorkspace');
    expect(editor.status.text).toContain('Quantum C+');
  });
});
