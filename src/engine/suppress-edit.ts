import { commentStartsAt, extractScripts } from './ast.js';
import { manifestKind } from './deps/manifests.js';
import { extension, fileKind } from './filetype.js';
import { readSuppressions } from './suppress.js';
import type { SourceFile } from './types.js';

type Wrap = (text: string) => string;
const SLASHES: Wrap = (text) => `// ${text}`;
const HASH: Wrap = (text) => `# ${text}`;
const MARKUP: Wrap = (text) => `<!-- ${text} -->`;
const DASHES: Wrap = (text) => `-- ${text}`;
const JSX_CHILD: Wrap = (text) => `{/* ${text} */}`;

const BY_EXTENSION: Record<string, Wrap> = { xml: MARKUP, svg: MARKUP, md: MARKUP, mdx: JSX_CHILD, sql: DASHES, lua: DASHES, pl: HASH, ex: HASH, exs: HASH, css: (text) => `/* ${text} */`, scss: SLASHES, less: SLASHES };

/** Whether `delimiter` is open at the end of the text, going by its number of occurrences. */
const isOpen = (before: string, delimiter: string): boolean => before.split(delimiter).length % 2 === 0;

/** Whether the last line belongs to a YAML text block, which starts with `|` or `>` on a less indented line. */
function inYamlBlock(before: string, indent: number): boolean {
  const lines = before.split('\n');
  let width = indent;
  for (let i = lines.length - 1; i >= 0 && width > 0; i--) {
    const line = lines[i] as string;
    if (line.trim() === '') continue;
    const current = line.length - line.trimStart().length;
    if (current >= width) continue;
    if (/(?:^|[\s:-])[|>][+-]?\d?[+-]?\s*(?:#.*)?$/.test(line)) return true;
    width = current;
  }
  return false;
}

/**
 * The comment line that hides one finding, to insert above `line`. Null when the format has no comments, such as JSON,
 * or when a comment there would become part of a string or of the page.
 */
export function insertSuppression({ path, content }: SourceFile, line: number, ruleId: string): string | null {
  const lines = content.split('\n');
  const target = lines[line - 1];
  if (target === undefined) return null;
  const indent = /^[ \t]*/.exec(target)?.[0] ?? '';
  const before = lines.slice(0, line - 1).join('\n');
  // A comment cannot stand between the parts of a continued line.
  if (/\\\r?$/.test(before)) return null;

  const comment = (wrap: Wrap): string => indent + wrap(`qrypsol-ignore ${ruleId}`);
  const inserted = (wrap: Wrap): string => [...lines.slice(0, line - 1), comment(wrap), ...lines.slice(line - 1)].join('\n');
  const script = (source: string, name: string): string | null => {
    const at = before.length + (line > 1 ? 1 : 0) + indent.length;
    for (const wrap of [SLASHES, JSX_CHILD]) {
      const text = name === path ? inserted(wrap) : `${source.slice(0, at - indent.length)}${comment(wrap)}\n${source.slice(at - indent.length)}`;
      const found = commentStartsAt(text, name, at + (wrap === JSX_CHILD ? 1 : 0));
      if (found) return comment(wrap);
      // Without a syntax tree, a line comment is the best guess.
      if (found === null) return comment(SLASHES);
    }
    return null;
  };

  const kind = fileKind(path, content);
  const manifest = manifestKind(path);
  const ext = extension(path);
  let wrap: Wrap | undefined;
  if (kind === 'js') return script(content, path);
  if (kind === 'markup') {
    const code = extractScripts(content);
    if ((code.split('\n')[line - 1] ?? '').trim() !== '') return script(code, `${path}.tsx`);
    // Inside a tag that spans several lines, a comment would be read as attributes.
    if (before.lastIndexOf('<') > before.lastIndexOf('>')) return null;
    wrap = MARKUP;
  } else if (ext === 'json' || manifest === 'package.json' || manifest === 'package-lock') return null;
  else if (manifest) wrap = manifest === 'go.mod' ? SLASHES : HASH;
  else if (ext === 'json5' || ext === 'jsonc') wrap = SLASHES;
  else if (BY_EXTENSION[ext]) wrap = BY_EXTENSION[ext];
  else if (['python', 'ruby', 'config', 'docker', 'shell', 'nginx'].includes(kind)) wrap = HASH;
  else if (['go', 'java', 'kotlin', 'rust', 'php'].includes(kind)) wrap = SLASHES;
  else if (kind === 'code' && !['vb', 'erl'].includes(ext)) wrap = SLASHES;
  if (!wrap) return null;

  if (kind === 'php' && before.lastIndexOf('<?') <= before.lastIndexOf('?>')) return null;
  if (['go', 'kotlin', 'java', 'python', 'code'].includes(kind) || manifest === 'pyproject') {
    if (isOpen(before, '"""') || (kind === 'python' && isOpen(before, "'''")) || (kind === 'go' && isOpen(before, '`'))) return null;
  }
  if (/^ya?ml$/.test(ext) && inYamlBlock(before, indent.length)) return null;
  // The last word belongs to the code that reads these comments.
  return readSuppressions(inserted(wrap))(ruleId, line + 1) ? comment(wrap) : null;
}

