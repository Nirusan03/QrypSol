import { parse, type ParserPlugin } from '@babel/parser';
import babelTraverse, { type Binding, type NodePath, type TraverseOptions } from '@babel/traverse';
import * as t from '@babel/types';
import {
  classifyCipher,
  classifyHash,
  classifyJwa,
  classifyKeyType,
  classifyTls,
  type CryptoMatch,
  ec,
  rsa,
  type TlsVersion,
} from './algorithms.js';
import { blank } from './text.js';
import type { CryptoUsage } from './types.js';

// @babel/traverse is CommonJS. Node's ESM loader puts the function on `.default`, but bundlers and
// test runners may already have unwrapped it.
type Traverse = (parent: t.Node, options: TraverseOptions) => void;
export const traverse = ((babelTraverse as unknown as { default?: Traverse }).default ?? babelTraverse) as unknown as Traverse;
if (typeof traverse !== 'function') throw new Error('Could not load @babel/traverse');

export type WebPattern = 'web/dangerous-html' | 'web/eval' | 'web/command-injection' | 'web/cors-wildcard' | 'web/tls-verify-disabled';

export interface CryptoHit extends CryptoMatch {
  kind: 'crypto';
  usage: CryptoUsage;
  line: number;
  /** The value is used as a JOSE algorithm name. */
  jwt?: boolean;
}

export interface TlsHit {
  kind: 'tls';
  version: TlsVersion;
  /** `min` allows newer versions as well. `only` means TLS 1.3 cannot be negotiated. */
  bound: 'min' | 'only';
  line: number;
}

export interface CipherListHit {
  kind: 'cipher-list';
  value: string;
  line: number;
}

export interface WebHit {
  kind: 'web';
  pattern: WebPattern;
  line: number;
}

export type AstHit = CryptoHit | TlsHit | CipherListHit | WebHit;

export interface AstResult {
  /** False when the file could not be parsed and the caller should use line rules. */
  parsed: boolean;
  hits: AstHit[];
}

/** A value traced back to a module export or a global, e.g. `crypto` → `subtle` → `digest`. */
export interface Ref {
  module: string;
  members: string[];
}

const GLOBAL = '<global>';
const MAX_DEPTH = 12;

/** Packages that offer only classical public-key algorithms. */
const CLASSICAL_LIBRARIES: [RegExp, CryptoMatch][] = [
  [/^node-rsa$/, { algorithm: 'RSA', name: 'RSA (node-rsa)' }],
  [/^(elliptic|secp256k1|ecpair|eccrypto|@noble\/secp256k1|tiny-secp256k1)$/, { algorithm: 'EC', name: 'EC key secp256k1' }],
  [/^@noble\/curves\/(secp256k1|p256|p384|p521|nist)(\.js)?$/, { algorithm: 'EC', name: 'EC key (@noble/curves)' }],
  // qrypsol-ignore pqc/jwt-classical a name to look for, not a use
  [/^(@noble\/ed25519|@noble\/curves\/ed(25519|448)(\.js)?|@stablelib\/ed25519|ed25519)$/, { algorithm: 'EdDSA', name: 'Ed25519' }],
  [/^(@stablelib\/x25519|curve25519-js|x25519-js)$/, { algorithm: 'XDH', name: 'X25519' }],
  // qrypsol-ignore pqc/jwt-classical a name to look for, not a use
  [/^tweetnacl$/, { algorithm: 'EdDSA', name: 'Ed25519 / X25519 (tweetnacl)' }],
];

const PQ_LIBRARIES: [RegExp, CryptoMatch, CryptoUsage][] = [
  [/^@noble\/post-quantum\/ml-kem(\.js)?$/, { algorithm: 'ML-KEM', name: 'ML-KEM' }, 'key-exchange'],
  [/^@noble\/post-quantum\/ml-dsa(\.js)?$/, { algorithm: 'ML-DSA', name: 'ML-DSA' }, 'sign'],
  [/^@noble\/post-quantum\/slh-dsa(\.js)?$/, { algorithm: 'SLH-DSA', name: 'SLH-DSA' }, 'sign'],
];

const HASH_PACKAGES = /^(?:blueimp-|js-)?(md5|sha1)(?:\.js)?$/;

/** WebCrypto algorithm names. The operation decides the usage for RSA and EC names. */
const WEBCRYPTO: Record<string, [CryptoMatch, CryptoUsage]> = {
  'rsassa-pkcs1-v1_5': [{ algorithm: 'RSA', name: 'RSA' }, 'sign'],
  'rsa-pss': [{ algorithm: 'RSA', name: 'RSA' }, 'sign'],
  'rsa-oaep': [{ algorithm: 'RSA', name: 'RSA' }, 'encrypt'],
  ecdsa: [{ algorithm: 'ECDSA', name: 'ECDSA' }, 'sign'],
  ecdh: [{ algorithm: 'ECDH', name: 'ECDH' }, 'key-exchange'],
  // qrypsol-ignore pqc/jwt-classical a name to look for, not a use
  ed25519: [{ algorithm: 'EdDSA', name: 'Ed25519' }, 'sign'],
  // qrypsol-ignore pqc/jwt-classical a name to look for, not a use
  ed448: [{ algorithm: 'EdDSA', name: 'Ed448' }, 'sign'],
  x25519: [{ algorithm: 'XDH', name: 'X25519' }, 'key-exchange'],
  x448: [{ algorithm: 'XDH', name: 'X448' }, 'key-exchange'],
};

/** Babel records one Error per problem it recovers from. Skipping their stack traces keeps garbage input fast. */
function withoutStackTraces<T>(work: () => T): T {
  const limit = Error.stackTraceLimit;
  Error.stackTraceLimit = 0;
  try {
    return work();
  } finally {
    Error.stackTraceLimit = limit;
  }
}

function parseSource(code: string, filename: string, onError?: (message: string) => void): t.File | null {
  const typescript = /\.[mc]?tsx?$/.test(filename);
  const jsx = !/\.[mc]?ts$/.test(filename);
  const base: ParserPlugin[] = ['decorators', 'explicitResourceManagement'];
  const attempts: ParserPlugin[][] = typescript
    ? [[...base, 'typescript', ...(jsx ? (['jsx'] as const) : [])]]
    : [
        [...base, 'jsx', 'flow'],
        [...base, 'jsx', 'typescript'],
      ];
  for (const plugins of attempts) {
    try {
      return parse(code, {
        sourceType: 'unambiguous',
        sourceFilename: filename,
        errorRecovery: true,
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowImportExportEverywhere: true,
        allowSuperOutsideMethod: true,
        allowUndeclaredExports: true,
        plugins,
      });
    } catch (error) {
      // Try the next plugin set.
      onError?.((error as Error).message);
    }
  }
  return null;
}

/** The syntax tree with scopes for a codemod, or null when the code does not parse. */
export const syntaxTree = (code: string, filename: string): t.File | null => withoutStackTraces(() => parseSource(code, filename));

/** What the parser complains about. `parsed` is false when it had to give up. */
export function syntaxErrors(code: string, filename: string): { parsed: boolean; errors: string[] } {
  const fatal: string[] = [];
  const ast = withoutStackTraces(() => parseSource(code, filename, (message) => fatal.push(message))) as (t.File & { errors?: Error[] | null }) | null;
  return ast ? { parsed: true, errors: (ast.errors ?? []).map(({ message }) => message) } : { parsed: false, errors: fatal };
}

/** Whether a comment starts at this offset. Null when the code does not parse. */
export function commentStartsAt(code: string, filename: string, offset: number): boolean | null {
  const ast = withoutStackTraces(() => parseSource(code, filename));
  if (!ast) return null;
  return ast.comments?.some((comment) => comment.start === offset) ?? false;
}

/** Keeps only `<script>` bodies and blanks the rest, so line numbers stay correct. */
export function extractScripts(markup: string): string {
  let out = '';
  let cursor = 0;
  const open = /<script\b/gi;
  const close = /<\/script\s*>/gi;
  for (let tag = open.exec(markup); tag; tag = open.exec(markup)) {
    const start = markup.indexOf('>', tag.index) + 1;
    if (start === 0) break;
    close.lastIndex = start;
    const end = close.exec(markup);
    if (!end) break;
    const isData = /\btype\s*=\s*["']?(?:application\/(?:ld\+)?json|text\/(?:template|x-))/i.test(markup.slice(tag.index, start));
    const code = markup.slice(start, end.index);
    out += blank(markup.slice(cursor, start)) + (isData ? blank(code) : code);
    cursor = end.index;
    open.lastIndex = close.lastIndex;
  }
  return out + blank(markup.slice(cursor));
}

/** Strips wrappers that do not change the value: `x as T`, `x!`, `(x)`, `(0, x)`, `await x`. */
export function unwrap(path: NodePath | null | undefined): NodePath | null {
  let current = path ?? null;
  while (current) {
    if (
      current.isTSAsExpression() ||
      current.isTSNonNullExpression() ||
      current.isTSSatisfiesExpression() ||
      current.isTSTypeAssertion() ||
      current.isParenthesizedExpression() ||
      current.isTypeCastExpression()
    ) {
      current = current.get('expression') as NodePath;
    } else if (current.isSequenceExpression()) {
      current = (current.get('expressions') as NodePath[]).at(-1) ?? null;
    } else {
      return current;
    }
  }
  return null;
}

const list = (value: NodePath | NodePath[]): NodePath[] => (Array.isArray(value) ? value : [value]);

export function propertyName(path: NodePath): string | null {
  const node = path.node;
  if (!t.isObjectProperty(node) && !t.isObjectMethod(node) && !t.isMemberExpression(node) && !t.isOptionalMemberExpression(node)) return null;
  const key = t.isObjectProperty(node) || t.isObjectMethod(node) ? node.key : node.property;
  if (!node.computed && t.isIdentifier(key)) return key.name;
  return t.isStringLiteral(key) ? key.value : null;
}

/** Path of keys leading to `name` inside a destructuring pattern, e.g. `{ a: { b: name } }` → [a, b]. */
function patternKeys(pattern: t.Node, name: string): string[] | null {
  if (t.isIdentifier(pattern)) return pattern.name === name ? [] : null;
  if (t.isAssignmentPattern(pattern)) return patternKeys(pattern.left, name);
  if (!t.isObjectPattern(pattern)) return null;
  for (const property of pattern.properties) {
    if (!t.isObjectProperty(property)) continue;
    const key = t.isIdentifier(property.key) ? property.key.name : t.isStringLiteral(property.key) ? property.key.value : null;
    const rest = patternKeys(property.value, name);
    if (key !== null && rest) return [key, ...rest];
  }
  return null;
}

const normalizeModule = (name: string): string => name.replace(/^node:/, '');

function normalizeRef(ref: Ref): Ref {
  let { module, members } = ref;
  members = members.filter((member) => member !== 'default');
  if (module === GLOBAL) {
    while (members[0] && ['globalThis', 'window', 'self', 'global'].includes(members[0]) && members.length > 1) members = members.slice(1);
    if (members[0] === 'crypto') [module, members] = ['crypto', members.slice(1)];
  }
  if (module === 'crypto') members = members.filter((member) => member !== 'webcrypto');
  return { module, members };
}

export function resolveRef(input: NodePath | null | undefined, depth = 0): Ref | null {
  const path = unwrap(input);
  if (!path || depth > MAX_DEPTH) return null;

  if (path.isIdentifier()) {
    const binding = path.scope.getBinding(path.node.name);
    return binding ? resolveBinding(binding, path.node.name, depth + 1) : { module: GLOBAL, members: [path.node.name] };
  }
  if (path.isMemberExpression() || path.isOptionalMemberExpression()) {
    const name = propertyName(path);
    const object = resolveRef(path.get('object') as NodePath, depth + 1);
    return name && object ? normalizeRef({ module: object.module, members: [...object.members, name] }) : null;
  }
  if (path.isAwaitExpression()) return resolveRef(path.get('argument'), depth + 1);
  if (path.isLogicalExpression()) return resolveRef(path.get('left'), depth + 1) ?? resolveRef(path.get('right'), depth + 1);
  if (path.isCallExpression()) {
    const source = requiredModule(path);
    if (source) return normalizeRef({ module: source, members: [] });
    const callee = path.get('callee') as NodePath;
    const target = resolveRef(callee, depth + 1);
    // promisify(crypto.generateKeyPair) and fn.bind(...) still call the same function.
    if (target?.module === 'util' && target.members.at(-1) === 'promisify') return resolveRef(path.get('arguments')[0], depth + 1);
    if (target?.members.at(-1) === 'bind') return { module: target.module, members: target.members.slice(0, -1) };
  }
  return null;
}

/** `require('x')` and `import('x')`. */
function requiredModule(path: NodePath<t.CallExpression>): string | null {
  const callee = path.node.callee;
  const isRequire = t.isIdentifier(callee, { name: 'require' }) && !path.scope.getBinding('require');
  const argument = path.node.arguments[0];
  return (isRequire || t.isImport(callee)) && t.isStringLiteral(argument) ? normalizeModule(argument.value) : null;
}

function resolveBinding(binding: Binding, name: string, depth: number): Ref | null {
  const { path } = binding;
  const declaration = path.parentPath;
  if (declaration?.isImportDeclaration()) {
    const module = normalizeModule(declaration.node.source.value);
    if (path.isImportSpecifier()) {
      const imported = path.node.imported;
      return normalizeRef({ module, members: [t.isIdentifier(imported) ? imported.name : imported.value] });
    }
    return normalizeRef({ module, members: [] });
  }
  if (path.isTSImportEqualsDeclaration()) {
    const reference = path.node.moduleReference;
    return t.isTSExternalModuleReference(reference) ? normalizeRef({ module: normalizeModule(reference.expression.value), members: [] }) : null;
  }
  if (path.isVariableDeclarator()) {
    const keys = patternKeys(path.node.id, name);
    const source = keys && resolveRef(path.get('init') as NodePath, depth);
    return source ? normalizeRef({ module: source.module, members: [...source.members, ...keys] }) : null;
  }
  return null;
}

/** The initial value of a variable, following destructuring and parameter defaults. */
function bindingValue(path: NodePath<t.Identifier>, depth: number): NodePath | null {
  const { name } = path.node;
  const binding = path.scope.getBinding(name);
  if (!binding) return null;
  if (binding.path.isVariableDeclarator()) {
    let value: NodePath | null = binding.path.get('init') as NodePath;
    for (const key of patternKeys(binding.path.node.id, name) ?? []) value = objectValue(value, key, depth + 1);
    return value;
  }
  if (binding.kind === 'param') {
    const parameter = binding.path.isAssignmentPattern()
      ? binding.path
      : list(binding.scope.path.get('params') as NodePath | NodePath[]).find(
          (candidate) => candidate.isAssignmentPattern() && t.isIdentifier(candidate.node.left, { name }),
        );
    return parameter?.isAssignmentPattern() ? (parameter.get('right') as NodePath) : null;
  }
  return null;
}

/** Babel does not create bindings for TS enums, so look them up at the top level of the file. */
function enumMember(from: NodePath, name: string, key: string): NodePath | null {
  for (const statement of list(from.scope.getProgramParent().path.get('body') as NodePath | NodePath[])) {
    const declaration = statement.isExportNamedDeclaration() ? (statement.get('declaration') as NodePath) : statement;
    if (!declaration.isTSEnumDeclaration() || declaration.node.id.name !== name) continue;
    for (const member of declaration.get('members') as NodePath<t.TSEnumMember>[]) {
      const { id } = member.node;
      if ((t.isIdentifier(id) ? id.name : id.value) === key) return member.get('initializer') as NodePath;
    }
  }
  return null;
}

/** Value of `key` in an object literal or TS enum, following variables. */
export function objectValue(input: NodePath | null | undefined, key: string, depth = 0): NodePath | null {
  const path = unwrap(input);
  if (!path || depth > MAX_DEPTH) return null;
  if (path.isIdentifier()) {
    const { name } = path.node;
    if (!path.scope.getBinding(name)) return enumMember(path, name, key);
    return objectValue(bindingValue(path, depth), key, depth + 1);
  }
  if (path.isMemberExpression()) {
    const name = propertyName(path);
    return name ? objectValue(objectValue(path.get('object'), name, depth + 1), key, depth + 1) : null;
  }
  // Object.freeze({...})
  if (path.isCallExpression() && t.isMemberExpression(path.node.callee) && t.isIdentifier(path.node.callee.object, { name: 'Object' })) {
    return objectValue(path.get('arguments')[0], key, depth + 1);
  }
  if (!path.isObjectExpression()) return null;
  for (const property of [...path.get('properties')].reverse()) {
    if (property.isObjectProperty() && propertyName(property) === key) return property.get('value') as NodePath;
    if (property.isSpreadElement()) {
      const spread = objectValue(property.get('argument'), key, depth + 1);
      if (spread) return spread;
    }
  }
  return null;
}

/** `.expect('Access-Control-Allow-Origin', '*')` looks at a header in a test, and sets nothing. */
const isAssertion = (callee: t.Node): boolean =>
  t.isMemberExpression(callee) && !callee.computed && t.isIdentifier(callee.property) && /^(?:expect|assert\w*|(?:strictE|deepE|e)qual|toHaveProperty|\w*[cC]alledWith\w*)$/.test(callee.property.name);

/** Whether a setting can be `false`, `0` or `'0'`. */
function canBeOff(input: NodePath | null | undefined, depth = 0): boolean {
  const path = unwrap(input);
  if (!path || depth > MAX_DEPTH) return false;
  if (path.isBooleanLiteral()) return !path.node.value;
  if (path.isNumericLiteral()) return path.node.value === 0;
  if (path.isStringLiteral()) return path.node.value === '0';
  if (path.isConditionalExpression()) return canBeOff(path.get('consequent'), depth + 1) || canBeOff(path.get('alternate'), depth + 1);
  return path.isIdentifier() && canBeOff(bindingValue(path, depth), depth + 1);
}

/** Every string the expression can evaluate to, as far as this file shows. */
export function resolveStrings(input: NodePath | null | undefined, depth = 0): string[] {
  const path = unwrap(input);
  if (!path || depth > MAX_DEPTH) return [];
  const next = (child: NodePath | null | undefined): string[] => resolveStrings(child, depth + 1);

  if (path.isStringLiteral()) return [path.node.value];
  if (path.isTemplateLiteral()) return path.node.expressions.length === 0 ? [path.node.quasis[0]?.value.cooked ?? ''] : [];
  if (path.isConditionalExpression()) return [...next(path.get('consequent')), ...next(path.get('alternate'))];
  if (path.isLogicalExpression()) return [...next(path.get('left')), ...next(path.get('right'))];
  if (path.isArrayExpression()) return (path.get('elements') as NodePath[]).flatMap(next);
  if (path.isIdentifier()) return next(bindingValue(path, depth));
  if (path.isMemberExpression() || path.isOptionalMemberExpression()) {
    const name = propertyName(path);
    return name ? next(objectValue(path.get('object') as NodePath, name, depth + 1)) : [];
  }
  return [];
}

function resolveNumber(input: NodePath | null | undefined): number | undefined {
  const path = unwrap(input);
  if (path?.isNumericLiteral()) return path.node.value;
  if (path?.isIdentifier()) return resolveNumber(bindingValue(path, 0));
  if (path?.isMemberExpression()) {
    const name = propertyName(path);
    return name ? resolveNumber(objectValue(path.get('object'), name)) : undefined;
  }
  return undefined;
}

/** True for template literals or concatenation that include a non-constant part. */
function isDynamicString(input: NodePath | null | undefined, depth = 0): boolean {
  const path = unwrap(input);
  if (!path || depth > MAX_DEPTH) return false;
  if (path.isTemplateLiteral()) return (path.get('expressions') as NodePath[]).some((part) => !isConstant(part));
  if (path.isBinaryExpression({ operator: '+' })) {
    const sides = [path.get('left') as NodePath, path.get('right')];
    return sides.some((side) => isDynamicString(side, depth + 1) || !(isConstant(side) || unwrap(side)?.isTemplateLiteral() || unwrap(side)?.isBinaryExpression()));
  }
  if (path.isIdentifier()) return isDynamicString(bindingValue(path, depth), depth + 1);
  return false;
}

function isConstant(path: NodePath): boolean {
  const value = unwrap(path);
  return Boolean(value?.isNumericLiteral() || resolveStrings(value).length > 0 || resolveNumber(value) !== undefined);
}

class Analyzer {
  readonly hits: AstHit[] = [];

  /** Points at the method name, so chained multi-line calls report the line that matters. */
  private lineOf(node: t.Node): number {
    let anchor = node;
    if (t.isCallExpression(node) || t.isOptionalCallExpression(node) || t.isNewExpression(node)) {
      anchor = t.isMemberExpression(node.callee) || t.isOptionalMemberExpression(node.callee) ? node.callee.property : node.callee;
    }
    return anchor.loc?.start.line ?? node.loc?.start.line ?? 1;
  }

  private crypto(node: t.Node, match: CryptoMatch | null, usage: CryptoUsage, jwt = false): void {
    if (match) this.hits.push({ kind: 'crypto', ...match, usage, line: this.lineOf(node), ...(jwt ? { jwt } : {}) });
  }

  private web(node: t.Node, pattern: WebPattern): void {
    this.hits.push({ kind: 'web', pattern, line: this.lineOf(node) });
  }

  run(ast: t.File): void {
    traverse(ast, {
      ImportDeclaration: (path) => {
        if (path.node.importKind !== 'type') this.library(path.node, normalizeModule(path.node.source.value));
      },
      CallExpression: (path) => this.call(path),
      OptionalCallExpression: (path) => this.call(path),
      ObjectProperty: (path) => {
        const name = propertyName(path);
        if (name && !path.parentPath.isObjectPattern()) this.property(path.node, name, path.get('value') as NodePath);
      },
      AssignmentExpression: (path) => {
        const left = path.get('left') as NodePath;
        const name = propertyName(left);
        if (name) this.property(path.node, name, path.get('right'));
      },
      VariableDeclarator: (path) => {
        // Exported constants are used in other files, so report them where they are defined.
        const exported = path.parentPath.parentPath?.isExportNamedDeclaration();
        if (exported && t.isIdentifier(path.node.id)) this.property(path.node, path.node.id.name, path.get('init') as NodePath);
      },
      JSXAttribute: (path) => {
        if (path.node.name.name === 'dangerouslySetInnerHTML') this.web(path.node, 'web/dangerous-html');
      },
    });
  }

  private library(node: t.Node, module: string): void {
    for (const [pattern, match] of CLASSICAL_LIBRARIES) if (pattern.test(module)) this.crypto(node, match, 'library');
    for (const [pattern, match, usage] of PQ_LIBRARIES) if (pattern.test(module)) this.crypto(node, match, usage);
  }

  private property(node: t.Node, name: string, value: NodePath): void {
    if (/alg/i.test(name)) {
      for (const candidate of new Set(resolveStrings(value))) {
        const jwa = classifyJwa(candidate);
        if (jwa) this.crypto(node, jwa, jwa.usage, true);
      }
    }
    if (/^(minVersion|maxVersion|secureProtocol|DEFAULT_MIN_VERSION|DEFAULT_MAX_VERSION)$/.test(name)) {
      for (const candidate of new Set(resolveStrings(value))) {
        const version = classifyTls(candidate);
        if (version) this.hits.push({ kind: 'tls', version, bound: /min/i.test(name) ? 'min' : 'only', line: this.lineOf(node) });
      }
    }
    if (name === 'ciphers') {
      for (const candidate of resolveStrings(value)) this.hits.push({ kind: 'cipher-list', value: candidate, line: this.lineOf(node) });
    }
    if ((name === 'origin' || /^access-control-allow-origin$/i.test(name)) && resolveStrings(value).includes('*')) {
      this.web(node, 'web/cors-wildcard');
    }
    if (name === 'dangerouslySetInnerHTML') this.web(node, 'web/dangerous-html');
    if ((name === 'rejectUnauthorized' || name === 'NODE_TLS_REJECT_UNAUTHORIZED') && canBeOff(value)) this.web(node, 'web/tls-verify-disabled');
  }

  private call(path: NodePath<t.CallExpression> | NodePath<t.OptionalCallExpression>): void {
    const { node } = path;
    if (path.isCallExpression()) {
      const module = requiredModule(path);
      if (module) return this.library(node, module);
    }
    const args = path.get('arguments') as NodePath[];
    if (args.length >= 2 && resolveStrings(args[0]).some((name) => /^access-control-allow-origin$/i.test(name)) && resolveStrings(args[1]).includes('*') && !isAssertion(node.callee)) {
      this.web(node, 'web/cors-wildcard');
    }

    const ref = resolveRef(path.get('callee') as NodePath);
    if (!ref) return;
    const method = ref.members.at(-1) ?? '';
    switch (ref.module) {
      case GLOBAL:
        if (method === 'eval' && ref.members.length === 1) this.web(node, 'web/eval');
        return;
      case 'child_process':
        if ((method === 'exec' || method === 'execSync') && isDynamicString(args[0])) this.web(node, 'web/command-injection');
        return;
      case 'cors':
        // cors() without an origin option allows every origin.
        if (ref.members.length === 0 && (args.length === 0 || (unwrap(args[0])?.isObjectExpression() && !objectValue(args[0], 'origin') && !this.hasMethod(args[0], 'origin')))) {
          this.web(node, 'web/cors-wildcard');
        }
        return;
      case 'crypto':
        if (ref.members[0] === 'subtle') this.webcrypto(node, method, args);
        else if (ref.members.length === 1) this.nodeCrypto(node, method, args);
        return;
      case 'jose':
        this.jose(node, method, args);
        return;
      case 'node-forge':
        this.forge(node, ref.members, args);
        return;
      default:
        this.hashPackage(node, ref);
    }
  }

  private hasMethod(input: NodePath | undefined, name: string): boolean {
    const path = unwrap(input);
    return Boolean(path?.isObjectExpression() && path.get('properties').some((property) => property.isSpreadElement() || propertyName(property) === name));
  }

  private nodeCrypto(node: t.Node, method: string, args: NodePath[]): void {
    const first = [...new Set(resolveStrings(args[0]))];
    switch (method) {
      case 'generateKeyPair':
      case 'generateKeyPairSync': {
        const bits = resolveNumber(objectValue(args[1], 'modulusLength'));
        const curve = resolveStrings(objectValue(args[1], 'namedCurve'))[0];
        for (const type of first) this.crypto(node, classifyKeyType(type, { ...(bits ? { bits } : {}), ...(curve ? { curve } : {}) }), 'keygen');
        return;
      }
      case 'createHash':
      case 'hash':
        for (const name of first) this.crypto(node, classifyHash(name), 'digest');
        return;
      case 'createHmac':
        for (const name of first) this.crypto(node, this.hmac(name), 'mac');
        return;
      case 'pbkdf2':
      case 'pbkdf2Sync':
        for (const name of new Set(resolveStrings(args[4]))) {
          const hash = classifyHash(name);
          const strong = hash?.algorithm === 'SHA-2' || hash?.algorithm === 'SHA-3';
          this.crypto(node, hash && strong ? { algorithm: 'PASSWORD-KDF', name: `PBKDF2-${hash.name}` } : hash, strong ? 'kdf' : 'mac');
        }
        return;
      case 'scrypt':
      case 'scryptSync':
        this.crypto(node, { algorithm: 'PASSWORD-KDF', name: 'scrypt' }, 'kdf');
        return;
      case 'createCipheriv':
      case 'createDecipheriv':
      case 'createCipher':
      case 'createDecipher':
        for (const name of first) this.crypto(node, classifyCipher(name), 'cipher');
        return;
      case 'createSign':
      case 'createVerify':
      case 'sign':
      case 'verify': {
        // With a null digest, sign() and verify() may be using ML-DSA, so the key type is unknown.
        const oneShot = method === 'sign' || method === 'verify';
        if (oneShot && first.length === 0) return;
        const names = first.length > 0 ? first : [''];
        for (const name of names) {
          const rsaOnly = /^rsa/i.test(name);
          this.crypto(node, rsaOnly ? rsa() : { algorithm: 'RSA/ECDSA', name: 'RSA or ECDSA signature' }, 'sign');
          const hash = classifyHash(name);
          if (hash && hash.algorithm !== 'SHA-2' && hash.algorithm !== 'SHA-3') this.crypto(node, hash, 'digest');
        }
        return;
      }
      case 'createECDH':
        this.crypto(node, ec('ECDH', first[0]), 'key-exchange');
        return;
      case 'createDiffieHellman':
      case 'createDiffieHellmanGroup':
      case 'getDiffieHellman':
        this.crypto(node, { algorithm: 'DH', name: 'Diffie-Hellman' }, 'key-exchange');
        return;
      case 'diffieHellman':
        this.crypto(node, { algorithm: 'ECDH', name: 'ECDH or X25519' }, 'key-exchange');
        return;
      case 'publicEncrypt':
      case 'privateDecrypt':
      case 'privateEncrypt':
      case 'publicDecrypt':
        this.crypto(node, rsa(), 'encrypt');
        return;
      default:
    }
  }

  private hmac(name: string): CryptoMatch | null {
    const hash = classifyHash(name);
    if (!hash) return null;
    const strong = hash.algorithm === 'SHA-2' || hash.algorithm === 'SHA-3';
    return { ...hash, algorithm: strong ? 'HMAC' : hash.algorithm, name: `HMAC-${hash.name}` };
  }

  private webcrypto(node: t.Node, method: string, args: NodePath[]): void {
    const position: Record<string, number> = { importKey: 2, wrapKey: 3, unwrapKey: 3 };
    const algorithm = args[position[method] ?? 0];
    const names = new Set([...resolveStrings(algorithm), ...resolveStrings(objectValue(algorithm, 'name'))]);
    const curve = resolveStrings(objectValue(algorithm, 'namedCurve'))[0];
    const bits = resolveNumber(objectValue(algorithm, 'modulusLength'));

    for (const name of names) {
      if (method === 'digest') {
        this.crypto(node, classifyHash(name), 'digest');
        continue;
      }
      const known = WEBCRYPTO[name.toLowerCase()];
      if (known) {
        const [match, usage] = known;
        const named = match.algorithm === 'RSA' ? rsa(bits) : match.algorithm === 'ECDSA' || match.algorithm === 'ECDH' ? ec(match.algorithm, curve) : match;
        this.crypto(node, named, method === 'generateKey' ? 'keygen' : usage);
        continue;
      }
      const postQuantum = classifyKeyType(name);
      if (postQuantum) this.crypto(node, postQuantum, method === 'generateKey' ? 'keygen' : postQuantum.algorithm === 'ML-KEM' ? 'key-exchange' : 'sign');
      const aes = /^AES-(GCM|CBC|CTR|KW)$/i.exec(name);
      const length = resolveNumber(objectValue(algorithm, 'length'));
      if (aes && length) this.crypto(node, classifyCipher(`aes-${length}-${aes[1]}`), 'cipher');
    }
    for (const name of [...resolveStrings(objectValue(algorithm, 'hash')), ...resolveStrings(objectValue(objectValue(algorithm, 'hash'), 'name'))]) {
      const hash = classifyHash(name);
      if (hash && hash.algorithm !== 'SHA-2') this.crypto(node, hash, 'digest');
    }
  }

  private jose(node: t.Node, method: string, args: NodePath[]): void {
    const position: Record<string, number> = { generateKeyPair: 0, importPKCS8: 1, importSPKI: 1, importX509: 1, importJWK: 1 };
    const index = position[method];
    if (index === undefined) return;
    for (const name of new Set(resolveStrings(args[index]))) {
      const jwa = classifyJwa(name);
      if (jwa) this.crypto(node, jwa, jwa.usage, true);
    }
  }

  private forge(node: t.Node, members: string[], args: NodePath[]): void {
    const route = members.join('.');
    if (/\brsa\.generateKeyPair$/.test(route)) {
      const bits = resolveNumber(args[0]) ?? resolveNumber(objectValue(args[0], 'bits'));
      this.crypto(node, rsa(bits), 'keygen');
    } else if (/\bed25519\./.test(route)) {
      // qrypsol-ignore pqc/jwt-classical a name to look for, not a use
      this.crypto(node, { algorithm: 'EdDSA', name: 'Ed25519' }, 'sign');
    }
    const digest = /\bmd\.(\w+)\.create$/.exec(route);
    if (digest) this.crypto(node, classifyHash(digest[1] as string), 'digest');
    if (/^cipher\.create(Dec|C)ipher$/.test(route)) for (const name of resolveStrings(args[0])) this.crypto(node, classifyCipher(name), 'cipher');
  }

  /** crypto-js and single-purpose hash packages. */
  private hashPackage(node: t.Node, ref: Ref): void {
    const single = HASH_PACKAGES.exec(ref.module);
    if (single) return this.crypto(node, classifyHash(single[1] as string), 'digest');
    const submodule = /^crypto-js(?:\/([\w-]+)(?:\.js)?)?$/.exec(ref.module);
    if (!submodule) return;
    for (const name of [submodule[1] ?? '', ...ref.members]) {
      const hmac = /^Hmac(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)$/i.exec(name);
      if (hmac) this.crypto(node, this.hmac(hmac[1] as string), 'mac');
      else if (/^(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160)$/i.test(name)) this.crypto(node, classifyHash(name), 'digest');
      else if (/^(DES|TripleDES|RC4|RC4Drop|Blowfish)$/i.test(name)) this.crypto(node, classifyCipher(name), 'cipher');
    }
  }
}

export function analyzeSource(code: string, filename: string): AstResult {
  const ast = withoutStackTraces(() => parseSource(code, filename));
  if (!ast) return { parsed: false, hits: [] };
  const analyzer = new Analyzer();
  try {
    analyzer.run(ast);
  } catch {
    // Babel's scope analysis throws on some invalid programs, such as duplicate declarations. One odd
    // file must not stop the scan: the caller lists it as not parsed and uses the line rules instead.
    return { parsed: false, hits: [] };
  }
  return { parsed: true, hits: analyzer.hits };
}
