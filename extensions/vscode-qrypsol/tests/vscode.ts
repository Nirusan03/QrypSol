// The part of the editor API that the extension uses, for tests outside of the editor.
import path from 'node:path';

export class Position {
  constructor(
    readonly line: number,
    readonly character: number,
  ) {}
}
export class Range {
  readonly start: Position;
  readonly end: Position;
  constructor(startLine: number, startCharacter: number, endLine: number, endCharacter: number) {
    this.start = new Position(startLine, startCharacter);
    this.end = new Position(endLine, endCharacter);
  }
}
export class Uri {
  private constructor(
    readonly scheme: string,
    readonly path: string,
  ) {}
  /** Like the editor: the path of an address has forward slashes on every system, as in /C:/app/a.js. */
  static file = (file: string): Uri => new Uri('file', path.sep === '/' ? file : `/${file.replaceAll(path.sep, '/')}`);
  static parse = (text: string): Uri => new Uri(text.slice(0, text.indexOf(':')), text.slice(text.indexOf(':') + 1));
  static joinPath = (uri: Uri, ...parts: string[]): Uri => new Uri(uri.scheme, path.posix.join(uri.path, ...parts));
  get fsPath(): string {
    return path.sep === '/' ? this.path : this.path.slice(1).replaceAll('/', path.sep);
  }
  toString = (): string => `${this.scheme}:${this.path}`;
}
export enum DiagnosticSeverity {
  Error,
  Warning,
  Information,
  Hint,
}
export class Diagnostic {
  source?: string;
  code?: { value: string; target: Uri };
  constructor(
    readonly range: Range,
    readonly message: string,
    readonly severity: DiagnosticSeverity,
  ) {}
}
export class CodeActionKind {
  static QuickFix = new CodeActionKind();
}
export class CodeAction {
  diagnostics?: Diagnostic[];
  command?: { command: string; arguments: unknown[] };
  edit?: WorkspaceEdit;
  disabled?: { reason: string };
  constructor(
    readonly title: string,
    readonly kind: CodeActionKind,
  ) {}
}
export class WorkspaceEdit {
  readonly inserts: { uri: Uri; position: Position; text: string }[] = [];
  insert(uri: Uri, position: Position, text: string): void {
    this.inserts.push({ uri, position, text });
  }
}
export enum StatusBarAlignment {
  Left = 1,
}
export enum EndOfLine {
  LF = 1,
  CRLF = 2,
}

export class TextDocument {
  version = 1;
  isDirty = false;
  constructor(
    readonly uri: Uri,
    private text: string,
  ) {}
  get eol(): EndOfLine {
    return this.text.includes('\r\n') ? EndOfLine.CRLF : EndOfLine.LF;
  }
  get lineCount(): number {
    return this.text.split('\n').length;
  }
  getText(): string {
    return this.text;
  }
  lineAt(line: number): { lineNumber: number; text: string; firstNonWhitespaceCharacterIndex: number } {
    const text = (this.text.split('\n')[line] as string).replace(/\r$/, '');
    return { lineNumber: line, text, firstNonWhitespaceCharacterIndex: text.length - text.trimStart().length };
  }
  edit(text: string): void {
    this.text = text;
    this.version++;
    this.isDirty = true;
  }
}

/** What the tests look at and change. */
export const editor = {
  settings: {} as Record<string, unknown>,
  clipboard: '',
  messages: [] as string[],
  diagnostics: new Map<string, readonly Diagnostic[]>(),
  status: { text: '', tooltip: '', command: '', name: '', show: (): void => undefined, hide: (): void => undefined },
  commands: new Map<string, (...args: never[]) => unknown>(),
  reset(): void {
    editor.settings = {};
    editor.clipboard = '';
    editor.messages = [];
    editor.diagnostics.clear();
    editor.commands.clear();
    workspace.textDocuments = [];
    workspace.workspaceFolders = undefined;
    window.activeTextEditor = undefined;
  },
};

const event = (): { dispose: () => void } => ({ dispose: () => undefined });
export const workspace = {
  textDocuments: [] as TextDocument[],
  workspaceFolders: undefined as { uri: Uri; name: string }[] | undefined,
  getWorkspaceFolder: (uri: Uri) => workspace.workspaceFolders?.find((folder) => uri.path === folder.uri.path || uri.path.startsWith(`${folder.uri.path}/`)),
  getConfiguration: () => ({ get: (key: string, fallback: unknown) => editor.settings[key] ?? fallback }),
  openTextDocument: async (uri: Uri) => workspace.textDocuments.find((document) => document.uri.toString() === uri.toString()),
  onDidOpenTextDocument: event,
  onDidSaveTextDocument: event,
  onDidCloseTextDocument: event,
  onDidDeleteFiles: event,
  onDidRenameFiles: event,
  onDidChangeWorkspaceFolders: event,
  onDidChangeConfiguration: event,
};
const say = async (message: string): Promise<void> => void editor.messages.push(message);
export const window = {
  activeTextEditor: undefined as { document: TextDocument; selection: { active: Position } } | undefined,
  createStatusBarItem: () => ({ ...editor.status, set text(value: string) { editor.status.text = value; }, set tooltip(value: string) { editor.status.tooltip = value; }, dispose: () => undefined }),
  createOutputChannel: () => ({ appendLine: () => undefined, dispose: () => undefined }),
  showInformationMessage: say,
  showWarningMessage: say,
  setStatusBarMessage: (message: string) => void editor.messages.push(message),
  onDidChangeActiveTextEditor: event,
};
export const languages = {
  createDiagnosticCollection: () => ({
    set: (uri: Uri, list: readonly Diagnostic[]) => void editor.diagnostics.set(uri.toString(), list),
    delete: (uri: Uri) => editor.diagnostics.delete(uri.toString()),
    clear: () => editor.diagnostics.clear(),
    dispose: () => undefined,
  }),
  registerCodeActionsProvider: event,
};
export const commands = {
  registerCommand: (name: string, run: (...args: never[]) => unknown) => {
    editor.commands.set(name, run);
    return event();
  },
  executeCommand: async () => undefined,
};
export const env = { clipboard: { writeText: async (text: string) => void (editor.clipboard = text) } };
