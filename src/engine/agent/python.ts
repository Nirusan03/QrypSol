import { maskPython } from '../text.js';
import type { SourceFile } from '../types.js';
import { AgentReport, CHECKING_NAME, HAS_LOGIN, OUTSIDE_NAME, OUTSIDE_PARAMETER, SQL_NAME, SQL_START } from './shared.js';

/** Packages that call a model, or that offer tools to one. */
const AGENT_IMPORT = /^[ \t]*(?:from|import)[ \t]+(?:mcp|fastmcp|anthropic|openai|agents|langchain\w*|langgraph|crewai\w*|autogen\w*|litellm|llama_index|smolagents|pydantic_ai|google\.generativeai|google\.genai|google\.adk|ollama|cohere|groq|mistralai|claude_agent_sdk|claude_code_sdk|semantic_kernel|dspy|haystack)\b/m;
const TOOL_DECORATOR = /^@(?:[\w.]{0,60}\.)?(?:tool|function_tool|call_tool|tool_plain|kernel_function|beta_tool)\b/;
/** `class SearchTool(BaseTool)`, whose method `_run` gets the input. */
const TOOL_CLASS = /^class\s+\w+\s*\([^)]{0,200}\b(?:BaseTool|StructuredTool|Tool)\b/;
const TOOL_METHOD = /^(?:_run|_arun|run|forward|execute)$/;

const MODEL_CALL = /\.(?:messages|completions|responses|chat)\.(?:create|parse|stream)\s*\(|\b(?:llm|model|chat\w{0,12}|agent|chain|client|crew|runner|Runner|assistant|gemini|gpt|claude|ollama)\w{0,20}(?:\(\))?\.(?:a?invoke|a?predict|generate_content(?:_async)?|a?generate|a?complete|kickoff|run_sync|run|chat|send_message)\s*\(|\blitellm\.a?completion\s*\(/;
const MODEL_FIELD = /\b(?:tool_?call|tool_?use|block)\w{0,10}(?:\.function\.arguments|\.input|\.args|\[["']args["']\])/;
const OUTSIDE_CALL = /(?<![\w.])input\s*\(|\brequest\.(?:args|form|json|data|values|query_params|get_json|body|query)\b|\bsys\.argv\b|\b(?:requests|httpx)\.(?:get|post)\s*\(|\burlopen\s*\(/;
const NUMBER_CALL = /^(?:int|float|bool|len|round|abs|hash|UUID|uuid\.UUID|Decimal|date\.fromisoformat|datetime\.fromisoformat)\s*\(/;
/** Types that leave no room for a free text. */
const LIMITED_TYPE = /^(?:Optional\[)?(?:int|float|bool|Decimal|date|datetime|UUID|Literal\[|Path\b(?!.*str))|\bLiteral\[|\bpattern\s*=|\bge\s*=|\ble\s*=/;

type Origin = 'input' | 'model' | 'outside';

/** One statement, with all of its lines. */
interface Statement {
  /** Offset of the first character after the indentation. */
  start: number;
  line: number;
  indent: number;
  /** The code, without comments. */
  text: string;
  /** The same, with blanks instead of the texts in quotes. What an f-string inserts stays. */
  bare: string;
}

function countLines(text: string, from: number, to: number): number {
  let count = 0;
  for (let i = text.indexOf('\n', from); i !== -1 && i < to; i = text.indexOf('\n', i + 1)) count++;
  return count;
}

/** Splits a file into statements. Brackets and backslashes continue a line. */
function statementsOf(text: string): Statement[] {
  const statements: Statement[] = [];
  const bare = withoutStrings(text);
  let line = 1;
  let i = 0;
  while (i < text.length) {
    const begin = i;
    const first = line;
    let depth = 0;
    let end = i;
    for (;;) {
      const newline = bare.indexOf('\n', end);
      const stop = newline === -1 ? bare.length : newline;
      for (let j = end; j < stop; j++) {
        const ch = bare[j];
        if (ch === '(' || ch === '[' || ch === '{') depth++;
        else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      }
      // A text in triple quotes has no line breaks in `bare`, so it does not end the statement.
      line += countLines(text, end, stop) + 1;
      end = stop + 1;
      const continues = depth > 0 || bare[stop - 1] === '\\';
      if (!continues || end >= bare.length || end - begin > MAX_STATEMENT) {
        i = end;
        const raw = text.slice(begin, stop);
        const content = raw.length - raw.trimStart().length;
        const code = raw.trim().slice(0, MAX_STATEMENT);
        if (code !== '') statements.push({ start: begin + content, line: first, indent: content, text: code, bare: bare.slice(begin + content, begin + content + code.length) });
        break;
      }
    }
  }
  return statements;
}

/** Blanks the contents of texts, and keeps the length. `f"a {x}"` becomes `f"  {x}"`. */
function withoutStrings(text: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i] as string;
    if (ch !== '"' && ch !== "'") {
      out.push(ch);
      i++;
      continue;
    }
    const isFormat = /[fF][rR]?$|[rR][fF]$/.test(text.slice(Math.max(0, i - 2), i));
    const quote = text.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
    out.push(quote);
    i += quote.length;
    while (i < text.length && !text.startsWith(quote, i)) {
      const at = text[i] as string;
      if (at === '\n' && quote.length === 1) break;
      if (at === '\\') {
        out.push('  ');
        i += 2;
      } else if (isFormat && at === '{' && text[i + 1] !== '{') {
        const close = text.indexOf('}', i);
        const stop = close === -1 || close - i > 400 ? i + 1 : close + 1;
        out.push(text.slice(i, stop).replace(/\n/g, ' '));
        i = stop;
      } else if (isFormat && at === '{') {
        out.push('  ');
        i += 2;
      } else {
        out.push(' ');
        i++;
      }
    }
    if (text.startsWith(quote, i)) {
      out.push(quote);
      i += quote.length;
    }
  }
  return out.join('').slice(0, text.length);
}

interface Argument {
  name?: string;
  /** With texts. */
  text: string;
  /** Without them. */
  bare: string;
}

/** Calls written by people are shorter. Without a limit, thousands of nested brackets would each be read to the end. */
const MAX_CALL = 3000;
const MAX_STATEMENT = 20_000;

/** The arguments of the call whose bracket opens at `open`. Offsets are the same in both texts. */
function argumentsAt({ text, bare }: Pick<Statement, 'text' | 'bare'>, open: number): Argument[] {
  const args: Argument[] = [];
  let depth = 0;
  let from = open + 1;
  const push = (to: number): void => {
    const name = /^\s*([A-Za-z_]\w{0,60})\s*=(?!=)/.exec(bare.slice(from, to));
    const start = from + (name?.[0].length ?? 0);
    if (bare.slice(start, to).trim() !== '') args.push({ ...(name?.[1] ? { name: name[1] } : {}), text: text.slice(start, to).trim(), bare: bare.slice(start, to).trim() });
  };
  const limit = Math.min(bare.length, open + MAX_CALL);
  for (let i = open; i < limit; i++) {
    const ch = bare[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (--depth === 0) {
        push(i);
        return args;
      }
    } else if (ch === ',' && depth === 1) {
      push(i);
      from = i + 1;
    }
  }
  push(limit);
  return args;
}

/** Calls of the functions that a pattern names, with their arguments. */
function callsIn(statement: Statement, pattern: RegExp): { name: string; args: Argument[]; at: number }[] {
  return [...statement.bare.matchAll(pattern)].map((match) => ({ name: match[1] ?? match[0], at: match.index, args: argumentsAt(statement, match.index + match[0].length - 1) }));
}

const PROCESS = /\b(?:subprocess|sp)\.(run|call|Popen|check_output|check_call)\s*\(/g;
const SHELL = /\b(os\.system|os\.popen|subprocess\.getoutput|subprocess\.getstatusoutput|asyncio\.create_subprocess_shell|commands\.getoutput)\s*\(/g;
const CODE = /(?<![\w.])(eval|exec)\s*\(/g;
const REMOVE = /\b(os\.(?:remove|unlink|rename|replace|rmdir|removedirs|chmod|symlink)|shutil\.(?:rmtree|move|copy|copyfile|copy2|copytree))\s*\(/g;
const OPEN = /(?<![\w.])(open|aiofiles\.open|io\.open)\s*\(/g;
const PATH_WRITE = /\.(write_text|write_bytes|unlink|rmdir|rename|replace)\s*\(/g;
const SQL = /\.(execute|executemany|executescript|raw|execute_sql|fetch|fetchrow|fetchval)\s*\(|\b(?:pd\.)?(read_sql(?:_query)?|text)\s*\(/g;

/** Values that somebody else decides about, by the name of the variable. */
class Scope {
  private readonly tainted = new Map<string, Origin>();
  /** Variables that hold a query with such a value in it. */
  readonly queries = new Set<string>();

  add(name: string, origin: Origin): void {
    this.tainted.set(name, origin);
  }

  clear(name: string): void {
    this.tainted.delete(name);
    this.queries.delete(name);
  }

  /** Where the values in an expression come from. A result of int() or of a function that checks is not counted. */
  originOf(bare: string): Origin | undefined {
    if (NUMBER_CALL.test(bare)) return undefined;
    const checked = /^(?:await\s+)?([\w.]{1,80})\s*\(/.exec(bare)?.[1];
    if (checked && (CHECKING_NAME.test(checked) || /(?:^|\.)basename$/.test(checked))) return undefined;
    let found: Origin | undefined;
    for (const [word] of bare.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) {
      const origin = this.tainted.get(word);
      if (origin && (found === undefined || found === 'outside')) found = origin;
    }
    return found;
  }

  names(bare: string): string[] {
    return [...new Set([...bare.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)].map(([word]) => word))].filter((word) => this.tainted.has(word));
  }
}

class PythonAuditor {
  constructor(
    private readonly report: AgentReport,
    private readonly statements: readonly Statement[],
    private readonly text: string,
  ) {}

  run(): void {
    this.block(0, this.statements.length, new Scope(), false);
    for (const statement of this.statements) this.settings(statement);
  }

  /** Walks through the statements of a file, a class or a function. Functions inside get a scope of their own. */
  private block(from: number, to: number, scope: Scope, isToolClass: boolean): void {
    /** Checks that hold inside of a block, such as `if name in ALLOWED:`. */
    const checked: { indent: number; names: string[]; origins: Origin[] }[] = [];
    for (let i = from; i < to; i++) {
      const statement = this.statements[i] as Statement;
      while (checked.length > 0 && statement.indent <= (checked.at(-1) as { indent: number }).indent) {
        const { names, origins } = checked.pop() as { names: string[]; origins: Origin[] };
        names.forEach((name, index) => scope.add(name, origins[index] as Origin));
      }
      if (/^(?:async\s+)?def\s|^class\s/.test(statement.bare)) {
        const end = this.endOf(i, to);
        if (statement.bare.startsWith('class')) this.block(i + 1, end, new Scope(), TOOL_CLASS.test(statement.bare));
        else this.definition(i, end, isToolClass);
        i = end - 1;
        continue;
      }
      const condition = /^(?:if|elif|while)\s+(.*):/s.exec(statement.bare)?.[1];
      if (condition !== undefined) {
        const names = this.checkedIn(condition, scope, statement.text);
        if (names.length > 0) {
          const negative = /\bnot\s+in\b|^not\b|!=|\bor\s+not\b|\bnot\s+[\w.(]/.test(condition);
          if (negative && this.leaves(i, this.endOf(i, to))) names.forEach((name) => scope.clear(name));
          else if (!negative) {
            checked.push({ indent: statement.indent, names, origins: names.map((name) => scope.originOf(name) ?? 'input') });
            names.forEach((name) => scope.clear(name));
          }
        }
      } else if (/^assert\b/.test(statement.bare)) {
        this.checkedIn(statement.bare, scope, statement.text).forEach((name) => scope.clear(name));
      } else {
        // validate_path(path) raises when the path is wrong.
        const call = /^(?:await\s+)?([\w.]{1,80})\s*\(/.exec(statement.bare);
        if (call && CHECKING_NAME.test((call[1] as string).split('.').at(-1) as string)) scope.names(statement.bare).forEach((name) => scope.clear(name));
      }
      this.sinks(statement, scope);
      this.prompts(statement, scope);
      this.assign(statement, scope);
    }
  }

  /** The statement after the block that starts at `index`. */
  private endOf(index: number, limit: number): number {
    const { indent } = this.statements[index] as Statement;
    let end = index + 1;
    while (end < limit && (this.statements[end] as Statement).indent > indent) end++;
    return end;
  }

  /** Whether a block ends the function: raise, return, continue or exit. */
  private leaves(from: number, to: number): boolean {
    return /:\s*(?:raise|return|continue|break|sys\.exit)\b/.test((this.statements[from] as Statement).bare) || this.statements.slice(from + 1, to).some(({ bare }) => /^(?:raise|return|continue|break|sys\.exit)\b/.test(bare));
  }

  /** Values that a condition compares with a list, a pattern or a folder. */
  private checkedIn(condition: string, scope: Scope, text: string): string[] {
    return scope.names(condition).filter((name) => {
      const word = name.replace(/\$/g, '\\$');
      return (
        new RegExp(`(?<![\\w.])${word}(?:\\.\\w{1,30}(?:\\(\\))?)?\\s+(?:not\\s+)?in\\s+(?!["'])`).test(condition) ||
        new RegExp(`(?<![\\w.])${word}\\s*(?:==|!=)\\s*["']`).test(condition) ||
        new RegExp(`\\bre\\.(?:fullmatch|match)\\(.{0,200}\\b${word}\\b`, 's').test(condition) ||
        new RegExp(`\\b(?:is_relative_to|startswith|commonpath|commonprefix)\\b`).test(condition) ||
        [...condition.matchAll(/([\w.]{1,80})\s*\(/g)].some(([, call = '']) => CHECKING_NAME.test(call.split('.').at(-1) as string) && text.includes(name))
      );
    });
  }

  private definition(index: number, end: number, isToolClass: boolean): void {
    const statement = this.statements[index] as Statement;
    const name = /def\s+(\w+)/.exec(statement.bare)?.[1] ?? '';
    let isTool = isToolClass && TOOL_METHOD.test(name);
    for (let i = index - 1; i >= 0 && (this.statements[i] as Statement).bare.startsWith('@') && (this.statements[i] as Statement).indent === statement.indent; i--) isTool ||= TOOL_DECORATOR.test((this.statements[i] as Statement).bare);

    const scope = new Scope();
    const open = statement.bare.indexOf('(');
    if (open !== -1) {
      for (const parameter of splitParameters(statement.text, statement.bare, open)) {
        if (/^(?:self|cls|ctx|context|_\w*)$/.test(parameter.name) || /\bContext\b/.test(parameter.type)) continue;
        if (isTool) {
          if (!LIMITED_TYPE.test(parameter.type)) scope.add(parameter.name, 'input');
        } else if (OUTSIDE_NAME.test(parameter.name) || OUTSIDE_PARAMETER.test(parameter.name)) scope.add(parameter.name, 'outside');
      }
    }
    // A body on the same line: def f(x): return eval(x)
    const inline = /\)\s*(?:->[^:]{0,200})?:\s*(\S.*)$/s.exec(statement.bare);
    if (inline?.[1]) {
      const at = statement.bare.length - inline[1].length;
      this.sinks({ ...statement, text: statement.text.slice(at), bare: inline[1] }, scope);
    }
    this.block(index + 1, end, scope, false);
  }

  /** Follows a value into the next variable, or forgets it when the variable gets another one. */
  private assign(statement: Statement, scope: Scope): void {
    const { bare, text } = statement;
    const match = /^([A-Za-z_][\w, \t]{0,200}?)\s*(?::\s*[^=]{1,200}?)?\s*(\+?)=(?!=)\s*/.exec(bare) ?? /^(?:async\s+)?for\s+([\w, ]{1,200}?)\s+in\s+()/.exec(bare) ?? /^(?:async\s+)?with\s+.{1,400}?\s+as\s+(\w+)()\s*:/s.exec(bare);
    if (!match) return;
    const value = bare.slice(match[0].length).trim();
    const raw = text.slice(match[0].length).trim();
    const origin = MODEL_CALL.test(value) || MODEL_FIELD.test(raw) ? 'model' : (scope.originOf(value || bare) ?? (OUTSIDE_CALL.test(value) && !NUMBER_CALL.test(value) ? 'outside' : undefined));
    const names = (match[1] ?? '').split(',').map((name) => name.trim()).filter(Boolean);
    for (const name of names) {
      if (origin) scope.add(name, origin);
      else if (match[2] !== '+') scope.clear(name);
      if (origin && SQL_START.test(raw)) scope.queries.add(name);
    }
  }

  private danger(line: number, origin: Origin | undefined, use: 'shell' | 'code' | 'file', subject: string): void {
    if (!origin || origin === 'outside') return;
    if (use === 'code') this.report.add('agent/model-output-exec', line, subject);
    else if (origin === 'model') this.report.add('agent/model-output-exec', line, subject, use === 'file' ? 'HIGH' : undefined);
    else this.report.add(use === 'shell' ? 'agent/tool-shell' : 'agent/tool-file-write', line, subject);
  }

  private lineAt({ line, text }: Statement, at: number): number {
    return line + countLines(text, 0, at);
  }

  private sinks(statement: Statement, scope: Scope): void {
    for (const { name, args, at } of callsIn(statement, SHELL)) this.danger(this.lineAt(statement, at), scope.originOf(args[0]?.bare ?? ''), 'shell', `${name}()`);
    for (const { name, args, at } of callsIn(statement, PROCESS)) {
      const line = this.lineAt(statement, at);
      const command = args.find((arg) => arg.name === undefined || arg.name === 'args');
      if (!command) continue;
      const inShell = args.some((arg) => arg.name === 'shell' && arg.bare === 'True');
      const items = command.bare.startsWith('[') ? argumentsAt(command, 0) : undefined;
      if (!items) this.danger(line, scope.originOf(command.bare), 'shell', inShell ? `subprocess.${name}() with shell=True` : `subprocess.${name}() with a program that the model chooses`);
      else if (inShell || /^["'](?:\/bin\/)?(?:ba|z|da)?sh["']$|^["'](?:cmd|powershell|pwsh)/.test(items[0]?.text ?? '')) this.danger(line, scope.originOf(command.bare), 'shell', `subprocess.${name}() in a shell`);
      else this.danger(line, scope.originOf(items[0]?.bare ?? ''), 'shell', `subprocess.${name}() with a program that the model chooses`);
    }
    if (!/^(?:async\s+)?def\s/.test(statement.bare)) for (const { name, args, at } of callsIn(statement, CODE)) this.danger(this.lineAt(statement, at), this.valueOf(args[0], scope), 'code', `${name}()`);
    for (const { name, args, at } of callsIn(statement, OPEN)) {
      const mode = args.find((arg, index) => arg.name === 'mode' || (index === 1 && arg.name === undefined))?.text ?? '';
      if (/^["'][rbt+]*[wax+]/.test(mode)) this.danger(this.lineAt(statement, at), scope.originOf(args[0]?.bare ?? ''), 'file', `${name}() for writing`);
    }
    for (const { name, args, at } of callsIn(statement, REMOVE)) for (const arg of args.slice(0, 2)) this.danger(this.lineAt(statement, at), scope.originOf(arg.bare), 'file', `${name}()`);
    for (const { name, at } of callsIn(statement, PATH_WRITE)) {
      // Path(file).write_text(...), or a variable in front of the dot.
      const before = statement.bare.slice(0, at);
      const receiver = /(?:[\w.]{1,80}\([^()]{0,300}\)|\([^()]{0,300}\)|[\w.[\]]{1,80})$/.exec(before)?.[0] ?? '';
      if (name !== 'replace' && name !== 'rename') this.danger(this.lineAt(statement, at), scope.originOf(receiver), 'file', `${name}()`);
    }
    for (const { name, args, at } of callsIn(statement, SQL)) this.sql(this.lineAt(statement, at), name, args[0], scope);
  }

  /** Also counts the answer of a model that is used right where it is asked for. */
  private valueOf(arg: Argument | undefined, scope: Scope): Origin | undefined {
    if (!arg) return undefined;
    return MODEL_CALL.test(arg.bare) || MODEL_FIELD.test(arg.text) ? 'model' : scope.originOf(arg.bare);
  }

  private sql(line: number, name: string, query: Argument | undefined, scope: Scope): void {
    if (!query) return;
    const origin = scope.originOf(query.bare);
    if (!origin || origin === 'outside') return;
    const word = query.bare.trim();
    if (SQL_START.test(query.text) || scope.queries.has(word)) this.report.add('agent/tool-sql', line, `${name}() with a query that contains the input`);
    else if (SQL_NAME.test(word)) this.report.add('agent/tool-sql', line, `${name}() runs any query the model writes`);
  }

  private prompts(statement: Statement, scope: Scope): void {
    const outside = (bare: string, text: string): boolean => scope.originOf(bare) !== undefined || OUTSIDE_CALL.test(bare) || MODEL_FIELD.test(text);
    const flag = (at: number): void => this.report.add('agent/prompt-injection', this.lineAt(statement, at), 'text from outside in the system prompt');
    // {"role": "system", "content": f"..."}
    for (const match of statement.text.matchAll(/["']role["']\s*:\s*["'](?:system|developer)["']\s*,\s*["']content["']\s*:\s*/g)) {
      const from = match.index + match[0].length;
      const to = this.valueEnd(statement.bare, from);
      if (outside(statement.bare.slice(from, to), statement.text.slice(from, to))) flag(from);
    }
    for (const match of statement.bare.matchAll(/[(,]\s*(?:system|instructions|system_prompt|system_message|system_instruction)\s*=\s*|\bSystemMessage\s*\(\s*(?:content\s*=\s*)?/g)) {
      const from = match.index + match[0].length;
      const to = this.valueEnd(statement.bare, from);
      if (outside(statement.bare.slice(from, to), statement.text.slice(from, to))) flag(from);
    }
  }

  /** Where a value inside brackets ends. */
  private valueEnd(bare: string, from: number): number {
    let depth = 0;
    const limit = Math.min(bare.length, from + MAX_CALL);
    for (let i = from; i < limit; i++) {
      const ch = bare[i];
      if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') {
        if (depth-- === 0) return i;
      } else if (ch === ',' && depth === 0) return i;
    }
    return limit;
  }

  // -------------------------------------------------------------- settings

  private settings(statement: Statement): void {
    const { text, bare, start } = statement;
    // api_key="...", "Authorization": "Bearer ...", TOKEN = "..."
    for (const match of text.matchAll(/(?:\b([A-Za-z_]\w{0,60})\s*(?::\s*str\s*)?=\s*|["']([\w-]{1,60})["']\s*:\s*)(["'])([^"'\n]{4,400})\3/g)) {
      const value = match[4] as string;
      const from = match.index + match[0].length - 1 - value.length;
      this.report.credential((match[1] ?? match[2]) as string, value, this.lineAt(statement, match.index), start + from, start + from + value.length);
    }
    for (const match of text.matchAll(/\b(?:os\.environ(?:\.get)?|os\.getenv)\s*[[(]\s*["'](\w{1,80})["']/g)) this.report.powerful(match[1] as string, this.lineAt(statement, match.index));
    for (const match of text.matchAll(/["'][a-z][a-z0-9+]{1,20}:\/\/(?:root|admin|postgres|sa):\{/gi)) this.report.add('agent/shared-credential', this.lineAt(statement, match.index), 'connects to the database as its administrator', 'MEDIUM');

    for (const match of bare.matchAll(/\b(ShellTool|BashProcess|PythonREPLTool|PythonAstREPLTool|PythonREPL)\s*\(/g)) this.report.add('agent/broad-access', this.lineAt(statement, match.index), `${match[1]} lets the agent run anything`);
    for (const match of bare.matchAll(/\b(allow_dangerous_\w{1,30}|dangerously_\w{1,40})\s*=\s*True\b/g)) this.report.add('agent/broad-access', this.lineAt(statement, match.index), `${match[1]} is switched on`);
    for (const match of text.matchAll(/\b(?:permission_mode\s*=\s*["']bypassPermissions["']|code_execution_mode\s*=\s*["']unsafe["'])/g)) this.report.add('agent/broad-access', this.lineAt(statement, match.index), match[0].startsWith('perm') ? 'the agent never asks for permission' : 'code of the agent runs without a sandbox');

    for (const match of text.matchAll(/\bhost\s*=\s*["'](?:0\.0\.0\.0|::)["']/g)) {
      if (!/\bFastMCP\b|\bmcp\b/.test(this.text) || !/\bsse\b|\bhttp\b|streamable|uvicorn/i.test(this.text)) continue;
      const line = this.lineAt(statement, match.index);
      if (!HAS_LOGIN.test(this.text)) this.report.add('agent/insecure-transport', line, 'listens on every network, without a login');
      else if (!/ssl_certfile|ssl_keyfile|ssl_context/.test(this.text)) this.report.add('agent/insecure-transport', line, 'listens on every network without TLS. That is fine behind a proxy that adds HTTPS', 'LOW');
    }
  }
}

/** The names and types in `def f(a: str, b: int = 1)`. */
function splitParameters(text: string, bare: string, open: number): { name: string; type: string }[] {
  const parameters: { name: string; type: string }[] = [];
  let depth = 0;
  let from = open + 1;
  const push = (to: number): void => {
    const match = /^\s*\*{0,2}([A-Za-z_]\w*)\s*(?::\s*(.*))?$/s.exec(text.slice(from, to));
    if (match) parameters.push({ name: match[1] as string, type: (match[2] ?? '').trim() });
    else {
      const withDefault = /^\s*\*{0,2}([A-Za-z_]\w*)\s*=/.exec(text.slice(from, to));
      if (withDefault) parameters.push({ name: withDefault[1] as string, type: '' });
    }
  };
  for (let i = open; i < bare.length; i++) {
    const ch = bare[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if ((ch === ')' || ch === ']' || ch === '}') && --depth === 0) {
      push(i);
      break;
    } else if (ch === ',' && depth === 1) {
      push(i);
      from = i + 1;
    }
  }
  return parameters;
}

/** Checks one Python file. Returns null when it has nothing to do with agents. */
export function auditPython(file: SourceFile): AgentReport | null {
  if (!AGENT_IMPORT.test(file.content)) return null;
  const report = new AgentReport(file);
  const text = maskPython(file.content);
  new PythonAuditor(report, statementsOf(text), text).run();
  return report;
}
