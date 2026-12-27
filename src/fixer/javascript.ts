import type { NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { extractScripts, propertyName, resolveRef, syntaxTree, traverse, unwrap } from '../engine/ast.js';
import { hashJudge } from './hashes.js';
import { SECRET_NOTE, SECRET_RULES, secretName } from './env.js';
import type { Edit, Fix, FixContext, Fixer, Target } from './types.js';

type Literal = NodePath<t.StringLiteral> | NodePath<t.TemplateLiteral>;

/** A string without variables, after wrappers such as `as T`. Nothing is traced through variables here: a constant can have other uses. */
function literalOf(input: NodePath | null | undefined): { path: Literal; value: string; start: number; end: number } | null {
  const path = unwrap(input);
  if (!path || (!path.isStringLiteral() && !path.isTemplateLiteral())) return null;
  const { start, end } = path.node;
  if (start == null || end == null) return null;
  if (path.isStringLiteral()) return { path, value: path.node.value, start, end };
  return path.node.expressions.length === 0 ? { path, value: path.node.quasis[0]?.value.cooked ?? '', start, end } : null;
}

/** Runs a visitor over a file that parses. Other files are left alone. */
function walk({ file, kind }: FixContext, visitor: Parameters<typeof traverse>[1]): void {
  if (kind !== 'js' && kind !== 'markup') return;
  const tree = kind === 'markup' ? syntaxTree(extractScripts(file.content), `${file.path}.tsx`) : syntaxTree(file.content, file.path);
  if (!tree) return;
  try {
    traverse(tree, visitor);
  } catch {
    // Babel's scope analysis throws on some invalid programs. The scanner does not trust them either.
  }
}

const lineOf = (node: t.Node): number => node.loc?.start.line ?? 1;
/** The line that the scanner reports for a call: the one with the name of the method. */
function callLine(node: t.CallExpression | t.OptionalCallExpression): number {
  const { callee } = node;
  return lineOf(t.isMemberExpression(callee) || t.isOptionalMemberExpression(callee) ? callee.property : callee);
}

/** The statement of a call, and the name of the function around it. Both tell what a hash is for. */
function surroundings(path: NodePath, content: string): string {
  const statement = path.getStatementParent()?.node ?? path.node;
  const around = path.getFunctionParent();
  const name = around?.isFunctionDeclaration() ? around.node.id?.name : around?.isObjectMethod() || around?.isClassMethod() ? (around.node.key as Partial<t.Identifier>).name : '';
  // A statement can hold a whole arrow function, so a limit keeps this quick.
  return `${name ?? ''} ${content.slice(statement.start ?? 0, Math.min(statement.end ?? 0, (path.node.end ?? 0) + 200))}`;
}

const HASH = /^(md5|sha-?1)$/i;

export const jsWeakHash: Fixer = {
  id: 'js-weak-hash',
  title: 'MD5 and SHA-1 to SHA-256 in JavaScript and TypeScript',
  ruleIds: ['pqc/md5', 'pqc/sha1'],
  tiers: ['safe', 'review-required'],
  note: 'SHA-256 gives other values than MD5 and SHA-1. Stored hashes, and checksums from other systems, no longer match.',
  find: (context) => {
    const fixes: Fix[] = [];
    const judge = hashJudge(context.file.content);
    const call = (path: NodePath<t.CallExpression> | NodePath<t.OptionalCallExpression>): void => {
      const literal = literalOf((path.get('arguments') as NodePath[])[0]);
      const old = literal && HASH.exec(literal.value)?.[1]?.toLowerCase().replace('-', '');
      if (!literal || !old) return;
      const ref = resolveRef(path.get('callee') as NodePath);
      const route = ref?.module === 'crypto' ? ref.members.join('.') : '';
      if (!['createHash', 'hash', 'subtle.digest'].includes(route)) return;
      const quote = context.file.content[literal.start] as string;
      const name = route === 'subtle.digest' ? 'SHA-256' : 'sha256';
      const line = callLine(path.node);
      const ruleId = old === 'md5' ? 'pqc/md5' : 'pqc/sha1';
      fixes.push({
        fixer: 'js-weak-hash',
        ruleId,
        line,
        title: `${old === 'md5' ? 'MD5' : 'SHA-1'} to SHA-256`,
        edits: [{ start: literal.start, end: literal.end, text: `${quote}${name}${quote} /* qrypsol: was ${old} */` }],
        targets: [{ ruleId, line }],
        ...judge(surroundings(path, context.file.content)),
      });
    };
    walk(context, { CallExpression: call, OptionalCallExpression: call });
    return fixes;
  },
};

const TLS_RULE: Record<string, string> = { TLSv1: 'pqc/tls-1.0', 'TLSv1.1': 'pqc/tls-1.1', 'TLSv1.2': 'pqc/tls-1.2' };
export const tlsRule = (version: string): string | undefined => (Object.hasOwn(TLS_RULE, version) ? TLS_RULE[version] : undefined);
const TLS_SETTING = /^(?:DEFAULT_)?(min|max)_?version$/i;

/** The minimum and maximum version of one set of options. They have to change together. */
interface TlsGroup {
  edits: Edit[];
  targets: Target[];
  raisesMinimum: boolean;
  unknownMaximum: boolean;
  tier: Fix['tier'];
}

export const jsLegacyTls: Fixer = {
  id: 'js-legacy-tls',
  title: 'TLS 1.3 as the oldest version in Node.js',
  ruleIds: ['pqc/tls-1.0', 'pqc/tls-1.1', 'pqc/tls-1.2'],
  tiers: ['safe', 'review-required'],
  note: 'Clients and servers without TLS 1.3 can no longer connect. That means software from before about 2019.',
  find: (context) => {
    const groups = new Map<string, TlsGroup>();
    const setting = (key: string, name: string, node: t.Node, value: NodePath, tier: Fix['tier']): void => {
      const bound = TLS_SETTING.exec(name)?.[1]?.toLowerCase();
      if (!bound) return;
      const group = groups.get(key) ?? { edits: [], targets: [], raisesMinimum: false, unknownMaximum: false, tier };
      groups.set(key, group);
      const literal = literalOf(value);
      const ruleId = literal && tlsRule(literal.value);
      if (bound === 'max' && literal?.value !== 'TLSv1.3' && !ruleId) group.unknownMaximum = true;
      if (!literal || !ruleId) return;
      if (bound === 'min') group.raisesMinimum = true;
      const quote = context.file.content[literal.start] as string;
      group.edits.push({ start: literal.start, end: literal.end, text: `${quote}TLSv1.3${quote}` });
      group.targets.push({ ruleId, line: lineOf(node) });
    };
    walk(context, {
      ObjectExpression: (path) => {
        const properties = path.get('properties') as NodePath[];
        // Options from elsewhere can contain a maximum that this file does not show.
        const tier = properties.some((property) => property.isSpreadElement()) ? 'review-required' : 'safe';
        for (const property of properties) {
          const name = property.isObjectProperty() ? propertyName(property) : null;
          if (name) setting(`object:${path.node.start}`, name, property.node, property.get('value') as NodePath, tier);
        }
      },
      AssignmentExpression: (path) => {
        const left = path.get('left') as NodePath;
        const name = left.isMemberExpression() ? propertyName(left) : null;
        if (!name || !left.isMemberExpression() || !TLS_SETTING.test(name)) return;
        const { start, end } = left.node.object;
        setting(`variable:${context.file.content.slice(start ?? 0, end ?? 0)}`, name, path.node, path.get('right'), 'safe');
      },
    });
    return [...groups.values()]
      .filter(({ edits, raisesMinimum, unknownMaximum }) => edits.length > 0 && !(raisesMinimum && unknownMaximum))
      .map(({ edits, targets, tier }) => ({
        fixer: 'js-legacy-tls',
        ruleId: (targets[0] as Target).ruleId,
        tier,
        line: (targets[0] as Target).line,
        title: 'Old TLS versions to TLS 1.3',
        edits,
        targets,
        ...(tier === 'safe' ? {} : { note: 'These options also use settings from another object. Check that it does not limit the version to TLS 1.2.' }),
      }));
  },
};

export const jsCorsWildcard: Fixer = {
  id: 'js-cors-wildcard',
  title: 'CORS origin from an environment variable',
  ruleIds: ['web/cors-wildcard'],
  tiers: ['review-required'],
  note: 'Set ALLOWED_ORIGIN to the address of your website. Until then, only https://example.com can call this API from a browser.',
  find: (context) => {
    const fixes: Fix[] = [];
    if (context.kind !== 'js') return fixes;
    walk(context, {
      ObjectProperty: (path) => {
        const literal = propertyName(path) === 'origin' && !path.parentPath.isObjectPattern() ? literalOf(path.get('value') as NodePath) : null;
        if (literal?.value !== '*') return;
        const line = lineOf(path.node);
        fixes.push({
          fixer: 'js-cors-wildcard',
          ruleId: 'web/cors-wildcard',
          tier: 'review-required',
          line,
          title: 'Any origin to one that you choose',
          edits: [{ start: literal.start, end: literal.end, text: "process.env.ALLOWED_ORIGIN || 'https://example.com'" }],
          targets: [{ ruleId: 'web/cors-wildcard', line }],
        });
      },
    });
    return fixes;
  },
};

/** The name that a value is given, when it stands where any expression can stand. Null for types, enums, keys and the like. */
function placeOf(path: NodePath): { name?: string } | null {
  const parent = path.parentPath;
  if (!parent) return null;
  const named = (node: t.Node | null | undefined): { name?: string } => {
    if (t.isIdentifier(node)) return { name: node.name };
    if (t.isStringLiteral(node)) return { name: node.value };
    return t.isMemberExpression(node) || t.isPrivateName(node) ? named(t.isPrivateName(node) ? node.id : node.property) : {};
  };
  if (parent.isVariableDeclarator()) return named(parent.node.id);
  if (parent.isObjectProperty() || parent.isClassProperty() || parent.isClassPrivateProperty()) return path.key === 'value' ? named(parent.node.key) : null;
  if (parent.isAssignmentExpression()) return path.key === 'right' ? named(parent.node.left) : null;
  if (parent.isAssignmentPattern()) return named(parent.node.left);
  const isExpression = parent.isCallExpression() || parent.isNewExpression() || parent.isArrayExpression() || parent.isReturnStatement() || parent.isLogicalExpression() || parent.isConditionalExpression();
  return isExpression ? {} : null;
}

export const jsSecret: Fixer = {
  id: 'js-secret',
  title: 'Secrets from environment variables in JavaScript and TypeScript',
  ruleIds: SECRET_RULES,
  tiers: ['review-required'],
  note: SECRET_NOTE,
  find: (context) => {
    const fixes: Fix[] = [];
    // Pages have no process.env. A secret that reaches the browser is public in any case.
    if (context.kind !== 'js' || context.secrets.length === 0) return fixes;
    const { content } = context.file;
    const known = new Map(context.secrets.map((match) => [match.start, match]));
    const literal = (path: Literal): void => {
      const { start, end } = path.node;
      const match = start == null ? undefined : known.get(start + 1);
      if (!match || end == null || match.end !== end - 1 || (path.isTemplateLiteral() && path.node.expressions.length > 0)) return;
      const place = placeOf(path);
      if (!place) return;
      const line = content.slice(0, match.start).split('\n').length;
      const base = { fixer: 'js-secret', ruleId: match.ruleId, tier: 'review-required' as const, line, targets: [{ ruleId: match.ruleId, line }] };
      const parent = path.parentPath;
      if (parent?.isLogicalExpression() && path.key === 'right' && !path.node.extra?.['parenthesized']) {
        const left = parent.get('left');
        const ref = resolveRef(left);
        const [first, second, name] = ref?.members ?? [];
        if (first === 'process' && second === 'env' && name && left.node.end != null && !left.node.extra?.['parenthesized']) {
          fixes.push({ ...base, title: `Built-in fallback for ${name} removed`, edits: [{ start: left.node.end, end, text: '' }], env: name });
          return;
        }
      }
      const name = context.envName(secretName(match.ruleId, place.name), content.slice(match.start, match.end));
      fixes.push({ ...base, title: `Secret to process.env.${name}`, edits: [{ start: start as number, end, text: `process.env.${name}` }], env: name });
    };
    walk(context, { StringLiteral: literal, TemplateLiteral: literal });
    return fixes;
  },
};
