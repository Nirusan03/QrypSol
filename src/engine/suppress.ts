const MARKER = 'qrypsol-ignore';
const COMMENT_BEFORE = /(\/\/|\/\*+|<!--|--|[#;*])[ \t]*$/;
const RULE = /^(?:secret|web|pqc|iac|deps|agent|cert|policy)\/[\w.*-]+$/;

const covers = (patterns: readonly string[], ruleId: string): boolean =>
  patterns.length === 0 || patterns.some((pattern) => (pattern.endsWith('/*') ? ruleId.startsWith(pattern.slice(0, -1)) : pattern === ruleId));

/**
 * Reads `// qrypsol-ignore` and `# qrypsol-ignore` comments. A comment covers its own line, or the next line when
 * it stands alone. Rule IDs right after the marker limit it to those rules. Any other text is a reason for the reader.
 */
export function readSuppressions(content: string): (ruleId: string, line: number) => boolean {
  const byLine = suppressionsByLine(content);
  return (ruleId, line) => byLine.get(line)?.some((rules) => covers(rules, ruleId)) ?? false;
}

/** The rules that comments name for each covered line. An empty list stands for all rules. */
export function suppressionsByLine(content: string): ReadonlyMap<number, string[][]> {
  const byLine = new Map<number, string[][]>();
  if (!content.includes(MARKER)) return byLine;
  let waiting: string[][] = [];
  content.split('\n').forEach((text, index) => {
    const at = text.indexOf(MARKER);
    const before = at === -1 ? '' : text.slice(0, at);
    const opener = COMMENT_BEFORE.exec(before.slice(-40));
    if (!opener || /^[\w-]/.test(text.slice(at + MARKER.length))) {
      if (waiting.length > 0) byLine.set(index + 1, waiting);
      waiting = [];
      return;
    }
    const rules: string[] = [];
    for (const word of text.slice(at + MARKER.length).split(/[\s,]+/)) {
      if (word === '') continue;
      if (!RULE.test(word)) break;
      rules.push(word);
    }
    const alone = /^[\s{]*$/.test(before.slice(0, before.length - opener[0].length));
    if (alone) {
      waiting.push(rules);
    } else {
      byLine.set(index + 1, [...waiting, rules]);
      waiting = [];
    }
  });
  return byLine;
}
