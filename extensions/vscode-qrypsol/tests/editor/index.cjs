// Runs inside a real editor. See scripts/test-in-editor.mjs. Never touches the clipboard, because that is the user's.
const assert = require('node:assert/strict');
const path = require('node:path');
const vscode = require('vscode');

async function until(what, test) {
  for (const end = Date.now() + 20_000; Date.now() < end; ) {
    const value = await test();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out: ${what}`);
}

exports.run = async () => {
  const root = vscode.workspace.workspaceFolders[0].uri;
  const uri = vscode.Uri.joinPath(root, 'app.ts');
  const ours = (target) => vscode.languages.getDiagnostics(target).filter(({ source }) => source === 'QrypSol');

  const extension = vscode.extensions.getExtension('qrypsol.vscode-qrypsol');
  assert.ok(extension, 'the extension is installed');
  await extension.activate();

  // The whole workspace is scanned at startup, so files that are not open have findings too.
  const other = vscode.Uri.joinPath(root, 'requirements.txt');
  await until('findings in a closed file', () => ours(other).length > 0);

  const document = await vscode.workspace.openTextDocument(uri);
  await vscode.window.showTextDocument(document);
  const [finding] = await until('findings in the open file', () => ours(uri).length > 0 && ours(uri));
  assert.equal(finding.code.value, 'pqc/md5');
  assert.equal(finding.severity, vscode.DiagnosticSeverity.Error);
  assert.equal(document.getText(finding.range), "return createHash('md5').update(text).digest('hex');");

  // The editor connects providers in the background, so the first request can come too early.
  const actions = await until('quick fixes', async () => {
    const all = await vscode.commands.executeCommand('vscode.executeCodeActionProvider', uri, finding.range, vscode.CodeActionKind.QuickFix.value);
    const own = all.filter(({ title }) => title.startsWith('QrypSol'));
    return own.length > 0 && own;
  });
  const titles = actions.map(({ title }) => title);
  assert.deepEqual(titles, ['QrypSol: Copy Agent Fix Prompt (MD5)', 'QrypSol: Suppress line with qrypsol-ignore (pqc/md5)']);

  // Apply the second one the way the light bulb does: first the edit, then the command.
  const suppress = actions.find(({ title }) => title.includes('Suppress'));
  assert.ok(await vscode.workspace.applyEdit(suppress.edit));
  await vscode.commands.executeCommand(suppress.command.command, ...suppress.command.arguments);
  assert.ok(document.getText().includes('\n  // qrypsol-ignore pqc/md5\n  return'));
  await until('the finding to disappear', () => ours(uri).length === 0);

  await vscode.window.activeTextEditor.edit((edit) => edit.insert(new vscode.Position(document.lineCount, 0), '\neval(text);\n'));
  await document.save();
  await until('a new finding after saving', () => ours(uri).some(({ code }) => code.value === 'web/eval'));

  require('node:fs').writeFileSync(path.join(root.fsPath, 'passed'), vscode.version);
};
