import { LineIndex } from '../text.js';
import type { SourceFile } from '../types.js';
import { Audit, isCredentialName } from './audit.js';

interface Instruction {
  name: string;
  /** Same length as in the file. Line breaks, escapes and comments between lines are blanked. */
  args: string;
  start: number;
}

interface Pair {
  key: string;
  /** Undefined for `ARG NAME` without a default. */
  value?: string;
  keyStart: number;
  start: number;
  end: number;
}

const HEREDOC = /<<-?(["']?)([A-Za-z_]\w{0,60})\1/g;

/** Splits a Dockerfile into instructions, with continued lines joined and heredoc bodies left out. */
export function readInstructions(text: string): Instruction[] {
  const lines: { start: number; text: string }[] = [];
  for (let start = 0; start <= text.length; ) {
    const end = text.indexOf('\n', start);
    const stop = end === -1 ? text.length : end;
    lines.push({ start, text: text.slice(start, stop) });
    start = stop + 1;
  }
  const escape = /^#[ \t]*escape[ \t]*=[ \t]*`/im.test(text.slice(0, 500)) ? '`' : '\\';
  const instructions: Instruction[] = [];
  for (let i = 0; i < lines.length; i++) {
    const first = lines[i] as { start: number; text: string };
    const head = /^[ \t]*([A-Za-z]+)(?=\s|$)/.exec(first.text);
    if (!head) continue;
    const parts: string[] = [];
    for (; i < lines.length; i++) {
      const line = (lines[i] as { text: string }).text;
      const isFirst = parts.length === 0;
      if (!isFirst && (/^\s*#/.test(line) || line.trim() === '')) {
        parts.push(' '.repeat(line.length));
        continue;
      }
      const body = line.trimEnd();
      if (!body.endsWith(escape)) {
        parts.push(line);
        break;
      }
      parts.push(body.slice(0, -1).padEnd(line.length));
    }
    const args = parts.join(' ').slice(head[0].length);
    const name = (head[1] as string).toUpperCase();
    instructions.push({ name, args, start: first.start + head[0].length });
    if (name === 'RUN' || name === 'COPY' || name === 'ADD') {
      for (const [, , delimiter] of args.matchAll(HEREDOC)) {
        do i++;
        while (i < lines.length && (lines[i] as { text: string }).text.trim() !== delimiter);
      }
    }
  }
  return instructions;
}

/** Reads `A=1 B="two words"`, and the old form `A value until the end`. */
function readPairs({ args, start }: Instruction, allowOldForm: boolean): Pair[] {
  const pairs: Pair[] = [];
  let i = 0;
  for (;;) {
    while (i < args.length && /\s/.test(args[i] as string)) i++;
    if (i >= args.length) return pairs;
    const keyStart = i;
    while (i < args.length && !/[\s=]/.test(args[i] as string)) i++;
    const key = args.slice(keyStart, i);
    if (args[i] !== '=') {
      if (allowOldForm && pairs.length === 0) {
        const value = args.slice(i).trim();
        const valueStart = value ? args.indexOf(value, i) : i;
        return [{ key, value, keyStart: start + keyStart, start: start + valueStart, end: start + valueStart + value.length }];
      }
      pairs.push({ key, keyStart: start + keyStart, start: start + i, end: start + i });
      continue;
    }
    const valueStart = ++i;
    let value = '';
    let quote = '';
    for (; i < args.length; i++) {
      const ch = args[i] as string;
      if (quote ? ch === quote : ch === '"' || ch === "'") quote = quote ? '' : ch;
      else if (ch === '\\' && quote !== "'" && i + 1 < args.length) value += args[++i];
      else if (!quote && /\s/.test(ch)) break;
      else value += ch;
    }
    pairs.push({ key, value, keyStart: start + keyStart, start: start + valueStart, end: start + i });
  }
}

const NON_ROOT_IMAGE = /nonroot|unprivileged|rootless|^cgr\.dev\/chainguard\/|(?:^|\/)bitnami(?:legacy|secure)?\//i;
const UNKNOWN = '\0';

/** Fills in variables. The result contains UNKNOWN where a value is only set at build time. */
const expand = (text: string, variables: ReadonlyMap<string, string>): string =>
  text.replace(/\$(?:\{(\w{1,100})(?::-([^{}]{0,200}))?\}|(\w{1,100}))/g, (_, braced: string, fallback: string | undefined, plain: string) => variables.get(braced ?? plain) ?? fallback ?? UNKNOWN);

interface Stage {
  image: string;
  line: number;
  user?: { name: string; line: number };
}

/** A command that creates a user, or the one the image already has. */
function userExample(image: string): string {
  const repository = image.split(/[:@]/)[0] ?? '';
  const name = repository.split('/').pop() ?? '';
  if (['node', 'deno', 'bun'].includes(name)) return `# The ${name} image already has this user.\nUSER ${name}`;
  if (/^mcr\.microsoft\.com\/dotnet\//.test(repository)) return '# .NET images already have this user.\nUSER $APP_UID';
  if (name === 'scratch') return 'USER 65532:65532';
  if (/distroless/.test(repository)) return 'USER nonroot';
  if (/alpine/i.test(image)) return 'RUN addgroup -S app && adduser -S -G app app\nUSER app';
  return 'RUN groupadd --system app && useradd --system --gid app --no-create-home app\nUSER app';
}

const envExample = (key: string): string => `# Remove ${key} from the ENV line. Pass it when the container starts:\n#   docker run --env-file .env IMAGE`;

function argExample(key: string): string {
  const id = key.toLowerCase();
  const command = /npm/i.test(key) ? 'npm ci' : './build.sh';
  return `RUN --mount=type=secret,id=${id} \\\n    ${key}="$(cat /run/secrets/${id})" ${command}\n# docker build --secret id=${id},env=${key} .`;
}

export function auditDockerfile(file: SourceFile): Audit {
  const audit = new Audit(file);
  const lines = new LineIndex(file.content);
  const stages = new Map<string, Stage>();
  const globals = new Map<string, string>();
  let variables = globals;
  let stage: Stage | undefined;

  for (const instruction of readInstructions(file.content)) {
    const { name, args, start } = instruction;
    const line = lines.lineAt(start);
    if (name === 'FROM') {
      const words = args.trim().split(/\s+/).filter((word) => !word.startsWith('--'));
      const image = expand(words[0] ?? '', globals);
      const parent = stages.get(image.toLowerCase());
      stage = { image: parent?.image ?? image, line, ...(parent?.user ? { user: parent.user } : {}) };
      if (words[1]?.toLowerCase() === 'as' && words[2]) stages.set(words[2].toLowerCase(), stage);
      variables = new Map();
    } else if (name === 'USER' && stage) {
      stage.user = { name: expand(args.trim(), variables), line };
    } else if (name === 'ENV' || name === 'ARG') {
      for (const pair of readPairs(instruction, name === 'ENV')) {
        const at = lines.lineAt(pair.keyStart);
        const example = name === 'ENV' ? envExample(pair.key) : argExample(pair.key);
        if (pair.value !== undefined) {
          // Quotes are only part of the notation.
          const value = expand(pair.value, variables);
          variables.set(pair.key, value.includes(UNKNOWN) ? UNKNOWN : value);
          audit.credential(pair.key, pair.value, at, pair.start, pair.end, example);
        } else {
          const inherited = globals.get(pair.key);
          if (inherited !== undefined) variables.set(pair.key, inherited);
          if (isCredentialName(pair.key)) audit.report('iac/hardcoded-secret', at, { severity: 'MEDIUM', subject: `${pair.key} as a build argument`, example });
        }
      }
    }
  }

  if (stage && !/windows|nanoserver/i.test(stage.image)) {
    const user = stage.user?.name.split(':')[0]?.trim();
    const example = userExample(stage.image);
    if (user === undefined) {
      if (!NON_ROOT_IMAGE.test(stage.image)) audit.report('iac/container-root', stage.line, { subject: 'no USER instruction', example });
    } else if (user === 'root' || /^0+$/.test(user)) {
      audit.report('iac/container-root', stage.user?.line ?? stage.line, { subject: `USER ${user}`, example });
    }
  }
  return audit;
}
