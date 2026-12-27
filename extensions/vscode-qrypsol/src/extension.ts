import path from 'node:path';
import * as vscode from 'vscode';
import { checkText, Project } from '../../../src/engine/project.js';
import { insertSuppression } from '../../../src/engine/suppress-edit.js';
import type { Finding } from '../../../src/engine/types.js';
import { findingPrompt } from '../../../src/reporters/markdown.js';

const SEVERITY: Record<Finding['severity'], vscode.DiagnosticSeverity> = {
  CRITICAL: vscode.DiagnosticSeverity.Error,
  HIGH: vscode.DiagnosticSeverity.Error,
  MEDIUM: vscode.DiagnosticSeverity.Warning,
  LOW: vscode.DiagnosticSeverity.Information,
};
const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
/** The page says in plain words what a rule means. The editor opens it only when somebody clicks the rule. */
const explanation = (rule: string): vscode.Uri => vscode.Uri.parse(`https://nirusan03.github.io/QrypSol/explain.html#${rule}`);
const RESCAN_DELAY_MS = 500;

/** Documents that hold text of the user. Others show output, diffs or settings. */
const isChecked = ({ uri }: vscode.TextDocument): boolean => ['file', 'untitled', 'vscode-remote', 'vscode-vfs'].includes(uri.scheme);

export class Controller implements vscode.Disposable, vscode.CodeActionProvider {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection('qrypsol');
  private readonly status = vscode.window.createStatusBarItem('qrypsol.grades', vscode.StatusBarAlignment.Left, 0);
  private readonly output = vscode.window.createOutputChannel('QrypSol');
  private readonly projects = new Map<string, Project>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly cache = new WeakMap<vscode.TextDocument, { version: number; findings: Promise<Finding[]> }>();
  private readonly subscriptions: vscode.Disposable[];
  private scanning = false;

  constructor() {
    this.status.name = 'QrypSol grades';
    this.status.command = 'qrypsol.scanWorkspace';
    const { workspace, window, commands, languages } = vscode;
    this.subscriptions = [
      this.diagnostics,
      this.status,
      this.output,
      workspace.onDidOpenTextDocument((document) => this.opened(document)),
      workspace.onDidSaveTextDocument((document) => this.saved(document)),
      workspace.onDidCloseTextDocument((document) => this.closed(document)),
      workspace.onDidDeleteFiles(({ files }) => this.removed(files)),
      workspace.onDidRenameFiles(({ files }) => this.removed(files.map(({ oldUri }) => oldUri))),
      workspace.onDidChangeWorkspaceFolders(({ removed }) => {
        for (const folder of removed) this.projects.delete(folder.uri.toString());
        this.diagnostics.clear();
        void this.start();
      }),
      workspace.onDidChangeConfiguration((event) => {
        if (event.affectsConfiguration('qrypsol')) this.showAll();
      }),
      window.onDidChangeActiveTextEditor(() => this.showStatus()),
      languages.registerCodeActionsProvider({ pattern: '**' }, this, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
      commands.registerCommand('qrypsol.scanWorkspace', () => this.scanWorkspace(true)),
      commands.registerCommand('qrypsol.copyFixPrompt', (uri?: vscode.Uri, id?: string) => this.copyFixPrompt(uri, id)),
      commands.registerCommand('qrypsol.checkDocument', (uri: vscode.Uri) => this.checkAgain(uri)),
    ];
  }

  dispose(): void {
    for (const timer of this.timers.values()) clearTimeout(timer);
    for (const subscription of this.subscriptions) subscription.dispose();
  }

  /** Checks what is open, and the whole workspace if the user wants that. */
  async start(): Promise<void> {
    for (const document of vscode.workspace.textDocuments) await this.opened(document);
    if (vscode.workspace.getConfiguration('qrypsol').get('scanWorkspaceOnStartup', true)) await this.scanWorkspace(false);
    this.showStatus();
  }

  /** The project folder of a file on this machine, with the path inside it. */
  private locate(uri: vscode.Uri): { project: Project; file: string; folder: vscode.WorkspaceFolder } | undefined {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder || folder.uri.scheme !== 'file') return undefined;
    const key = folder.uri.toString();
    const project = this.projects.get(key) ?? new Project(folder.uri.fsPath);
    this.projects.set(key, project);
    return { project, folder, file: path.relative(folder.uri.fsPath, uri.fsPath).split(path.sep).join('/') };
  }

  private report(error: unknown): void {
    const { message } = error as Error;
    this.output.appendLine(message);
    void vscode.window.showWarningMessage(`QrypSol: ${message}`);
  }

  async opened(document: vscode.TextDocument): Promise<void> {
    if (!isChecked(document)) return;
    try {
      const place = this.locate(document.uri);
      if (place) await place.project.update(place.file, document.getText());
      this.show(document.uri);
    } catch (error) {
      this.report(error);
    }
  }

  async saved(document: vscode.TextDocument): Promise<void> {
    if (!isChecked(document)) return;
    const place = this.locate(document.uri);
    if (!place) return this.show(document.uri);
    try {
      await place.project.saved(place.file, document.getText());
      this.showAll();
    } catch (error) {
      this.report(error);
    }
  }

  /** Files of a project keep their findings. Nothing else would ever clear the ones of a loose file. */
  private closed({ uri }: vscode.TextDocument): void {
    if (!this.locate(uri)) this.diagnostics.delete(uri);
  }

  private removed(uris: readonly vscode.Uri[]): void {
    for (const uri of uris) {
      const place = this.locate(uri);
      place?.project.remove(place.file);
      const { folder } = place ?? {};
      if (!folder) continue;
      clearTimeout(this.timers.get(folder.uri.toString()));
      // A renamed folder brings one event, but many files.
      this.timers.set(folder.uri.toString(), setTimeout(() => void this.scanWorkspace(false), RESCAN_DELAY_MS));
    }
    this.showAll();
  }

  async scanWorkspace(byUser: boolean): Promise<void> {
    const folders = (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === 'file');
    if (this.scanning) return;
    if (folders.length === 0) {
      if (byUser) void vscode.window.showInformationMessage('QrypSol: open a folder to scan it.');
      return;
    }
    this.scanning = true;
    try {
      for (const folder of folders) {
        const place = this.locate(folder.uri);
        await place?.project.scan((files) => {
          this.status.text = `$(sync~spin) QrypSol ${files}`;
          this.status.show();
        });
        // The scan read the files on disk. Unsaved text is newer.
        for (const document of vscode.workspace.textDocuments) if (document.isDirty && vscode.workspace.getWorkspaceFolder(document.uri) === folder) await this.opened(document);
      }
    } catch (error) {
      this.report(error);
    } finally {
      this.scanning = false;
    }
    this.showAll();
    if (byUser) await vscode.commands.executeCommand('workbench.actions.view.problems');
  }

  /** The findings of the text as it is now. */
  private findingsIn(document: vscode.TextDocument): Promise<Finding[]> {
    const cached = this.cache.get(document);
    if (cached?.version === document.version) return cached.findings;
    const place = this.locate(document.uri);
    const findings = place ? place.project.check(place.file, document.getText()) : Promise.resolve(checkText(path.basename(document.uri.path), document.getText()));
    this.cache.set(document, { version: document.version, findings });
    return findings;
  }

  /** The text can have changed since the last check, so the edit and the prompt are made for the current one. */
  async provideCodeActions(document: vscode.TextDocument, range: vscode.Range, context: vscode.CodeActionContext): Promise<vscode.CodeAction[]> {
    const known = this.projects.get(vscode.workspace.getWorkspaceFolder(document.uri)?.uri.toString() ?? '')?.visible().get(this.locate(document.uri)?.file ?? '') ?? [];
    const current = await this.findingsIn(document).catch(() => []);
    // The project-wide audit knows more about dependencies than a look at one manifest.
    const findings = [...current.filter(({ ruleId }) => !ruleId.startsWith('deps/') || !known.some((finding) => finding.ruleId.startsWith('deps/'))), ...(document.isDirty ? [] : known.filter(({ ruleId }) => ruleId.startsWith('deps/')))];
    return findings
      .filter(({ line, severity }) => line - 1 >= range.start.line && line - 1 <= range.end.line && isShown(severity))
      .flatMap((finding) => this.actionsFor(document, finding, context.diagnostics));
  }

  private actionsFor(document: vscode.TextDocument, finding: Finding, shown: readonly vscode.Diagnostic[]): vscode.CodeAction[] {
    const diagnostics = shown.filter(({ source, code, range }) => source === 'QrypSol' && typeof code === 'object' && code.value === finding.ruleId && range.start.line === finding.line - 1);
    const name = finding.subject ?? finding.title;

    const copy = new vscode.CodeAction(`QrypSol: Copy Agent Fix Prompt (${name})`, vscode.CodeActionKind.QuickFix);
    copy.diagnostics = diagnostics;
    copy.command = { command: 'qrypsol.copyFixPrompt', title: 'Copy Agent Fix Prompt', arguments: [document.uri, finding.id] };

    const suppress = new vscode.CodeAction(`QrypSol: Suppress line with qrypsol-ignore (${finding.ruleId})`, vscode.CodeActionKind.QuickFix);
    suppress.diagnostics = diagnostics;
    const eol = document.eol === vscode.EndOfLine.CRLF ? '\r\n' : '\n';
    const comment = insertSuppression({ path: finding.file, content: document.getText() }, finding.line, finding.ruleId);
    if (comment === null) {
      suppress.disabled = { reason: `A comment cannot stand here. To hide this finding, add "${finding.ruleId}" to disabledRuleIds in .qrypsolrc.json, or use a baseline.` };
    } else {
      suppress.edit = new vscode.WorkspaceEdit();
      suppress.edit.insert(document.uri, new vscode.Position(finding.line - 1, 0), comment + eol);
      suppress.command = { command: 'qrypsol.checkDocument', title: 'Check again', arguments: [document.uri] };
    }
    return [copy, suppress];
  }

  private async checkAgain(uri: vscode.Uri): Promise<void> {
    const document = vscode.workspace.textDocuments.find((candidate) => candidate.uri.toString() === uri.toString());
    if (document) await this.opened(document);
    this.showStatus();
  }

  /** Without arguments, which is how the command palette calls it, takes the finding at the cursor. */
  private async copyFixPrompt(uri?: vscode.Uri, id?: string): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    const document = uri ? await vscode.workspace.openTextDocument(uri) : editor?.document;
    if (!document) return void vscode.window.showInformationMessage('QrypSol: open a file with a finding first.');
    const place = this.locate(document.uri);
    const findings = [...(await this.findingsIn(document)), ...(place?.project.visible().get(place.file) ?? [])];
    const line = (editor?.selection.active.line ?? 0) + 1;
    const finding = findings.find((candidate) => (id === undefined ? candidate.line === line : candidate.id === id));
    if (!finding) return void vscode.window.showInformationMessage(id === undefined ? 'QrypSol: there is no finding on this line.' : 'QrypSol: this finding is gone. Check the file again.');
    // Snippets in the prompt are redacted, so no secret reaches the clipboard.
    await vscode.env.clipboard.writeText(findingPrompt(finding));
    vscode.window.setStatusBarMessage('$(check) Fix prompt copied. Paste it into your agent.', 4000);
  }

  private show(uri: vscode.Uri): void {
    const document = vscode.workspace.textDocuments.find((candidate) => candidate.uri.toString() === uri.toString());
    const place = this.locate(uri);
    const findings = place ? (place.project.visible().get(place.file) ?? []) : document ? checkText(path.basename(uri.path), document.getText()) : [];
    this.diagnostics.set(uri, findings.filter(({ severity }) => isShown(severity)).map((finding) => toDiagnostic(finding, document)));
    this.showStatus();
  }

  private showAll(): void {
    this.diagnostics.clear();
    const open = new Map(vscode.workspace.textDocuments.map((document) => [document.uri.toString(), document]));
    for (const folder of vscode.workspace.workspaceFolders ?? []) {
      for (const [file, findings] of this.projects.get(folder.uri.toString())?.visible() ?? []) {
        const uri = vscode.Uri.joinPath(folder.uri, ...file.split('/'));
        this.diagnostics.set(uri, findings.filter(({ severity }) => isShown(severity)).map((finding) => toDiagnostic(finding, open.get(uri.toString()))));
      }
    }
    for (const document of open.values()) if (isChecked(document) && !this.locate(document.uri)) this.show(document.uri);
    this.showStatus();
  }

  /** Shows the grades of the folder that the active file belongs to. */
  private showStatus(): void {
    if (this.scanning) return;
    const active = vscode.window.activeTextEditor;
    const folder = (active && vscode.workspace.getWorkspaceFolder(active.document.uri)) ?? vscode.workspace.workspaceFolders?.[0];
    if (!folder || folder.uri.scheme !== 'file') return this.status.hide();
    const project = this.projects.get(folder.uri.toString());
    const scores = project?.scores;
    if (!project || !scores) {
      this.status.text = '$(shield) QrypSol';
      this.status.tooltip = 'Scan the workspace to see its grades';
      return this.status.show();
    }
    const findings = project.all();
    const counts = ORDER.map((severity) => `${findings.filter((finding) => finding.severity === severity).length} ${severity.toLowerCase()}`).join(', ');
    this.status.text = `$(shield) Security ${scores.security.grade}  Quantum ${scores.quantum.grade}`;
    this.status.tooltip = `QrypSol grades for ${folder.name}\nSecurity hygiene: ${scores.security.score}/100\nQuantum readiness: ${scores.quantum.score}/100\nFindings: ${counts}\nClick to scan again`;
    this.status.show();
  }
}

function isShown(severity: Finding['severity']): boolean {
  const minimum = vscode.workspace.getConfiguration('qrypsol').get('minimumSeverity', 'low').toUpperCase();
  return ORDER.indexOf(severity) <= ORDER.indexOf(minimum);
}

function toDiagnostic(finding: Finding, document: vscode.TextDocument | undefined): vscode.Diagnostic {
  const line = finding.line - 1;
  // A file that is not open has no text here. The editor shortens the range to the real line.
  const range = document && line < document.lineCount ? codeRange(document.lineAt(line)) : new vscode.Range(line, 0, line, 1000);
  const subject = finding.subject ? ` (${finding.subject})` : '';
  const target = finding.replacement ? ` Move to ${finding.replacement}.` : '';
  const diagnostic = new vscode.Diagnostic(range, `${finding.title}${subject}. ${finding.why}${target}`, SEVERITY[finding.severity]);
  diagnostic.source = 'QrypSol';
  diagnostic.code = { value: finding.ruleId, target: explanation(finding.ruleId) };
  return diagnostic;
}

const codeRange = ({ lineNumber, text, firstNonWhitespaceCharacterIndex }: vscode.TextLine): vscode.Range =>
  new vscode.Range(lineNumber, firstNonWhitespaceCharacterIndex, lineNumber, Math.max(firstNonWhitespaceCharacterIndex + 1, text.trimEnd().length));

export function activate(context: vscode.ExtensionContext): void {
  const controller = new Controller();
  context.subscriptions.push(controller);
  void controller.start();
}
