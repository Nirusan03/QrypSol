import { spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { unquote } from '../diff/diff.js';
import { UserError } from '../engine/errors.js';
import { MAX_FILE_BYTES } from '../engine/walker.js';
import { OFFLINE } from '../guard/git.js';

export interface Commit {
  id: string;
  short: string;
  /** ISO 8601, in the time zone of the author. */
  date: string;
  author: string;
}

/** Lines that one commit added to one file, one after the other. */
export interface AddedLines {
  commit: Commit;
  file: string;
  /** Line number of the first one in that version of the file. */
  line: number;
  text: string;
}

export interface LogOptions {
  maxCommits: number;
  since?: string;
  allBranches?: boolean;
  /** Folder inside the repository. */
  within?: string;
}

/** Starts a line that holds a commit. Lines of a patch start with a sign, a space or a word, and never with this. */
const COMMIT = '\u0001';
const SEPARATOR = '\u0000';

/** Settings of the user or of the repository must not start a program or change the output. */
const SAFE_SETTINGS = ['-c', 'core.quotePath=false', '-c', 'core.fsmonitor=false', '-c', 'log.showSignature=false', '-c', 'diff.suppressBlankEmpty=false', '-c', 'diff.renames=true'];

export function logArguments({ maxCommits, since, allBranches, within }: LogOptions): string[] {
  return [
    ...SAFE_SETTINGS,
    'log',
    `--max-count=${maxCommits}`,
    ...(since === undefined ? [] : [`--since=${since}`]),
    `--format=${COMMIT}%H%x00%h%x00%aI%x00%an`,
    '--patch',
    '--unified=0',
    '--inter-hunk-context=0',
    '--diff-filter=ACMRT',
    '--find-renames',
    '--no-color',
    '--no-ext-diff',
    '--no-textconv',
    '--no-notes',
    '--no-show-signature',
    '--submodule=short',
    '--src-prefix=a/',
    '--dst-prefix=b/',
    '--output-indicator-new=+',
    '--output-indicator-old=-',
    ...(allBranches ? ['--all'] : ['HEAD']),
    '--',
    ...(within ? [`:(top,literal)${within}`] : []),
  ];
}

/** Reads the output of `git log --patch` line by line. */
export class LogReader {
  commits = 0;
  /** Files with more added text than a scan reads. */
  readonly skipped: string[] = [];
  private commit: Commit | undefined;
  private file: string | undefined;
  private removedLeft = 0;
  private addedLeft = 0;
  private start = 0;
  private lines: string[] = [];
  private size = 0;

  constructor(private readonly found: (added: AddedLines) => void) {}

  line(text: string): void {
    // Inside a hunk only the counts decide, because code can look like a header.
    if (this.removedLeft > 0 && text.startsWith('-')) {
      this.removedLeft--;
      return;
    }
    if (this.addedLeft > 0 && text.startsWith('+')) {
      this.addedLeft--;
      this.size += text.length;
      if (this.size <= MAX_FILE_BYTES) this.lines.push(text.slice(1));
      if (this.addedLeft === 0) this.flush();
      return;
    }
    if (text.startsWith(COMMIT)) {
      const [id = '', short = '', date = '', ...author] = text.slice(1).split(SEPARATOR);
      this.commits++;
      this.commit = { id, short, date, author: author.join(' ') };
      this.file = undefined;
    } else if (text.startsWith('+++ ')) {
      const name = unquote(text.slice(4));
      this.file = name.startsWith('b/') ? name.slice(2) : undefined;
      this.size = 0;
    } else if (text.startsWith('@@ ')) {
      const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(text);
      if (hunk) {
        this.removedLeft = Number(hunk[1] ?? 1);
        this.start = Number(hunk[2]);
        this.addedLeft = Number(hunk[3] ?? 1);
        this.lines = [];
      }
    }
  }

  private flush(): void {
    if (!this.commit || this.file === undefined) return;
    if (this.size > MAX_FILE_BYTES) this.skipped.push(this.file);
    else this.found({ commit: this.commit, file: this.file, line: this.start, text: this.lines.join('\n') });
    this.lines = [];
  }
}

/** Longer lines are data. They are cut, so that one line cannot fill the memory. */
const MAX_LINE = 4 * MAX_FILE_BYTES;

/** Runs `git log` and passes on what each commit added. Only a small part of the history is in memory at any time. */
export function readLog(cwd: string, options: LogOptions, found: (added: AddedLines) => void): Promise<Pick<LogReader, 'commits' | 'skipped'>> {
  return new Promise((resolve, reject) => {
    const child = spawn('git', logArguments(options), { cwd, env: { ...process.env, ...OFFLINE }, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    const reader = new LogReader(found);
    const decoder = new StringDecoder('utf8');
    let rest = '';
    let errors = '';
    const take = (text: string): void => {
      let from = 0;
      for (let end = text.indexOf('\n'); end !== -1; end = text.indexOf('\n', from)) {
        reader.line(rest + text.slice(from, end));
        rest = '';
        from = end + 1;
      }
      if (rest.length < MAX_LINE) rest += text.slice(from);
    };
    child.stdout.on('data', (chunk: Buffer) => {
      try {
        take(decoder.write(chunk));
      } catch (error) {
        child.kill();
        reject(error as Error);
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      if (errors.length < 4000) errors += chunk.toString();
    });
    child.on('error', (error: NodeJS.ErrnoException) => reject(new UserError(error.code === 'ENOENT' ? 'Git was not found. Install it, or check your PATH.' : `Could not run git: ${error.message}`)));
    child.on('close', (code) => {
      take(decoder.end());
      if (rest) reader.line(rest);
      if (code === 0) resolve(reader);
      else reject(new UserError(`git log failed: ${errors.trim() || `exit code ${String(code)}`}`));
    });
  });
}
