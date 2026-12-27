import { describe, expect, it } from 'vitest';
import { parseAllDocuments } from 'yaml';
import { blocksOf, entryOf, type HclValue, parseHcl } from '../src/engine/iac/hcl.js';
import { dig, isTrue, maskTemplates, parseYaml, TEMPLATE, textOf, type YamlNode } from '../src/engine/iac/yaml.js';
import { type CodeLanguage, maskCode } from '../src/engine/lexer.js';

describe('YAML reader', () => {
  const clean = (value: unknown): string => String(value).replace(/\s+/g, ' ').trim();
  const own = (node: YamlNode): unknown =>
    node.kind === 'scalar' ? clean(node.value) : node.kind === 'seq' ? node.items.map(own) : Object.fromEntries(node.entries.map((entry) => [clean(entry.key), own(entry.value)]));
  const reference = (value: unknown): unknown =>
    value === null || value === undefined
      ? ''
      : Array.isArray(value)
        ? value.map(reference)
        : typeof value === 'object'
          ? Object.fromEntries(Object.entries(value).map(([key, item]) => [clean(key), reference(item)]))
          : clean(value);

  it.each([
    ['maps and lists', 'a: 1\nb:\n  - x\n  - y: 2\n    z: 3\nc:\n- d\n'],
    ['nested lists', '- - a\n  - b\n-\n  - c\n'],
    ['quotes and escapes', 'a: "x\\ty: # no comment"\nb: \'it\'\'s\'\n"c d": e\n'],
    ['comments', 'a: b # comment\nc: d#e\n# f: g\n'],
    ['block scalars', 'a: |\n  one\n    two\n\n  three\nb: >-\n  folded\n  text\nc: |2\n    kept\n'],
    ['flow collections', 'a: {b: [1, "x, y", {c: d}], e: }\nf: [\n  g,\n  h\n]\n'],
    ['several documents', '---\na: 1\n---\nb: 2\n...\n'],
    ['anchors and aliases', 'a: &x\n  b: 1\nc: *x\nd: [*x]\n'],
    ['tags and URLs', 'a: !!str 1\nb: http://x.y:80/z\nc: !Ref Name\n'],
    ['values over several lines', 'a: one\n  two\nb: "three\n  four"\n'],
    ['Windows line ends', 'a:\r\n  - b\r\n  - c\r\n'],
  ])('reads %s like the yaml package', (_, text) => {
    const expected = [...parseAllDocuments(text, { schema: 'failsafe', logLevel: 'silent' })].map((document) => reference(document.toJS()));
    expect(parseYaml(text).map(own)).toEqual(expected);
  });

  it('knows the line of every value', () => {
    const [document] = parseYaml('a:\n  b:\n    - c\n    - d: e\n');
    const list = dig(document, 'a', 'b');
    expect(list?.kind === 'seq' && list.items.map((item) => item.line)).toEqual([3, 4]);
  });

  it('merges maps, and lets the map itself win', () => {
    const [document] = parseYaml('base: &base\n  privileged: true\n  user: root\nweb:\n  <<: *base\n  user: app\n');
    expect(isTrue(dig(document, 'web', 'privileged'))).toBe(true);
    expect(textOf(dig(document, 'web', 'user'))).toBe('app');
  });

  it('marks template expressions without moving any line', () => {
    const text = 'a: {{ .Values.user }}\n{{- if .Values.x }}\nb: 1\n{{- end }}\n';
    expect(maskTemplates(text).split('\n')).toHaveLength(text.split('\n').length);
    const [document] = parseYaml(text);
    expect(textOf(dig(document, 'a'))).toContain(TEMPLATE);
    expect(textOf(dig(document, 'b'))).toBe('1');
  });

  it('survives broken input', () => {
    for (const text of ['a: [', '{', '"', '- - -', '&', '*x', 'a: *a', '? ', '\t', 'a: &a\n  b: *a\n', '%', '|', ': :']) expect(() => parseYaml(text)).not.toThrow();
  });
});

describe('HCL reader', () => {
  const plain = (value: HclValue | undefined): unknown =>
    value?.kind === 'literal' ? value.value : value?.kind === 'list' ? value.items.map(plain) : value?.kind === 'object' ? Object.fromEntries(value.entries.map((entry) => [entry.key, plain(entry.value)])) : value?.kind;

  it('reads blocks, labels and values with their lines', () => {
    const file = parseHcl('resource "aws_x" "main" {\n  name  = "a"\n  count = 2\n  ports = [22, "80"]\n  tags = {\n    env = "dev"\n    "k" : true\n  }\n  nested {\n    on = false\n  }\n}\n');
    const [resource] = blocksOf(file, 'resource');
    expect(resource).toMatchObject({ labels: ['aws_x', 'main'], line: 1 });
    const value = (key: string): unknown => plain(entryOf(resource?.entries ?? [], key)?.value);
    expect([value('name'), value('count'), value('ports'), value('tags')]).toEqual(['a', '2', ['22', '80'], { env: 'dev', k: 'true' }]);
    expect(entryOf(resource?.entries ?? [], 'ports')?.line).toBe(4);
    expect(plain(entryOf(blocksOf(resource as never, 'nested')[0]?.entries ?? [], 'on')?.value)).toBe('false');
  });

  it('skips comments and does not end a block inside a string or heredoc', () => {
    const file = parseHcl('# resource "a" "b" {\n/* } */\nresource "x" "y" {\n  a = "}" // }\n  b = <<-EOT\n    }\n    resource "c" "d" {\n  EOT\n  c = 1\n}\nresource "z" "w" {}\n');
    expect(blocksOf(file, 'resource').map(({ labels }) => labels.join('.'))).toEqual(['x.y', 'z.w']);
    expect(entryOf(blocksOf(file, 'resource')[0]?.entries ?? [], 'c')?.line).toBe(9);
  });

  it('opens dynamic blocks', () => {
    const file = parseHcl('resource "a" "b" {\n  dynamic "ingress" {\n    for_each = var.x\n    content {\n      from_port = 22\n    }\n  }\n}\n');
    expect(blocksOf(blocksOf(file, 'resource')[0] as never, 'ingress')).toHaveLength(1);
  });

  it('survives broken input', () => {
    for (const text of ['resource "a" {', '}', '"', 'a = ', 'a = [', 'a = {', 'a = <<EOT\nx', '${', 'a = "${"', '/*', 'a b c', '= 1']) expect(() => parseHcl(text)).not.toThrow();
  });
});

describe('comment and string lexer', () => {
  /** The code with strings blanked, as the rules see it. */
  const code = (language: CodeLanguage, text: string): string => {
    const masked = maskCode(text, language);
    return [...masked.text].map((char, index) => (masked.inString[index] && char !== '\n' ? ' ' : char)).join('').replace(/ +/g, ' ').trim();
  };

  it.each<[CodeLanguage, string, string]>([
    ['go', 'a() // b()', 'a()'],
    ['go', "x := '\"'; a() // b()", "x := ; a()"],
    ['go', 'x := `b()\n\\`; a()', 'x := \n; a()'],
    ['java', 'x = """\nb()\n"""; a();', 'x = \n\n; a();'],
    ['java', "char q = '\\''; a();", 'char q = ; a();'],
    ['kotlin', '/* 1 /* 2 */ b() */ a()', 'a()'],
    ['kotlin', 'x = "${a("b()")}"', 'x = a( )'],
    ['rust', 'fn f<\'a>(x: &\'a u8) { a("b()") }', "fn f<'a>(x: &'a u8) { a( ) }"],
    ['rust', 'x = r##"b() "# "##; a()', 'x = ; a()'],
    ['php', '<b>b()</b><?php a(); # b()\n?> b() <?= a() ?>', 'a(); \n a()'],
    ['php', "<?php $x = <<<'E'\nb()\nE . a();", '$x = \n\n . a();'],
    ['ruby', "x = 'b()' # b()\na()", 'x = \na()'],
    ['ruby', 'x = <<~E\nE b()\nE\na()', 'x = \n\n\na()'],
    ['ruby', 'x = "1#{a("b()")}2"', 'x = a( )'],
    ['ruby', '=begin\nb()\n=end\na()', 'a()'],
  ])('%s: %j', (language, text, expected) => {
    const squash = (value: string): string => value.replace(/["'`#{}$?<>=]|php|\s/g, '');
    expect(squash(code(language, text))).toBe(squash(expected));
    expect(code(language, text)).not.toContain('b()');
  });

  it('never moves a character', () => {
    for (const language of ['go', 'java', 'kotlin', 'rust', 'php', 'ruby'] as const) {
      const text = '<?php\n"a#{"b"}" /* c\n */ \'d\' # e\n`f` // g\n"""h\n""" r#"i"# <<~J\nk\nJ\n"open';
      const { text: masked, inString } = maskCode(text, language);
      expect(masked).toHaveLength(text.length);
      expect(inString).toHaveLength(text.length);
      expect([...masked].map((char, index) => (char === '\n' ? index : -1)).filter((index) => index >= 0)).toEqual([...text].map((char, index) => (char === '\n' ? index : -1)).filter((index) => index >= 0));
    }
  });
});
