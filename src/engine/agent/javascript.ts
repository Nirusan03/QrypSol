import type { Binding, NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { objectValue, propertyName, resolveRef, resolveStrings, syntaxTree, traverse, unwrap } from '../ast.js';
import { maskCode } from '../lexer.js';
import type { SourceFile } from '../types.js';
import { AgentReport, CHECKING_NAME, HAS_LOGIN, OUTSIDE_NAME, OUTSIDE_PARAMETER, SQL_NAME, SQL_START } from './shared.js';

/** Packages that call a model, or that offer tools to one. */
const AGENT_MODULE = /^(?:@modelcontextprotocol\/|@anthropic-ai\/|openai(?:$|\/)|@openai\/|ai$|@ai-sdk\/|langchain(?:$|\/)|@langchain\/|fastmcp(?:$|\/)|mcp-framework(?:$|\/)|@google\/gen|ollama(?:$|\/)|cohere-ai|@mistralai\/|groq-sdk|@mastra\/|llamaindex)/;
const MCP_MODULE = /^(?:@modelcontextprotocol\/|fastmcp(?:$|\/)|mcp-framework(?:$|\/))/;
const DATABASE_MODULE = /^(?:pg|mysql2?|sqlite3?|better-sqlite3|postgres|knex|sequelize|typeorm|@prisma\/client|drizzle-orm|oracledb|mssql|@libsql\/client|duckdb)(?:$|\/)/;

/** Where a value comes from. `input` is what a model passes to a tool. */
type Origin = 'input' | 'model' | 'outside';

interface Taint {
  origin: Origin;
  /** The variables and fields that the value went through, such as `3.command`. A check of any of them counts. */
  through: ReadonlySet<string>;
}

/** The parameters of a tool whose schema only allows harmless values, such as numbers and fixed lists. */
type SafeFields = ReadonlySet<string>;
const NO_FIELDS: SafeFields = new Set();

/** Schema methods and JSON schema keys that leave no room for a free text. */
const LIMITING = new Set(['enum', 'nativeEnum', 'literal', 'number', 'int', 'integer', 'boolean', 'bigint', 'date', 'regex', 'uuid', 'uuidv4', 'ulid', 'cuid', 'cuid2', 'datetime', 'refine', 'superRefine', 'const', 'pattern']);
const TOOL_METHODS = new Set(['tool', 'registerTool', 'addTool']);
const HANDLER_KEYS = ['execute', 'handler', 'func', 'run', 'call', 'invoke', 'callback'];
const SCHEMA_KEYS = ['inputSchema', 'parameters', 'schema', 'input_schema', 'args', 'argsSchema'];

const FILE_WRITES: Record<string, readonly number[]> = Object.fromEntries([
  ...['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'rm', 'rmSync', 'rmdir', 'rmdirSync', 'unlink', 'unlinkSync', 'truncate', 'truncateSync', 'chmod', 'chmodSync', 'outputFile', 'outputFileSync', 'outputJson', 'writeJson', 'writeJSON', 'remove', 'removeSync', 'emptyDir'].map((name) => [name, [0]]),
  ...['rename', 'renameSync', 'move', 'moveSync'].map((name) => [name, [0, 1]]),
  ...['copyFile', 'copyFileSync', 'cp', 'cpSync', 'copy', 'copySync', 'symlink', 'symlinkSync'].map((name) => [name, [1]]),
]) as Record<string, readonly number[]>;
const FILE_MODULE = /^(?:fs|fs\/promises|fs-extra|graceful-fs)$/;
const SHELLS = /^(?:(?:\/usr)?\/bin\/)?(?:ba|z|da|k)?sh$|^(?:cmd|powershell|pwsh)(?:\.exe)?$/i;
const RAW_SQL = new Set(['query', 'execute', 'raw', 'unsafe', 'prepare', 'exec', 'run', 'all', 'get', 'each', '$queryRawUnsafe', '$executeRawUnsafe', 'executeSql']);
const MODEL_OBJECT = /^(?:llm|model|chat|chat_?model|agent|chain|client|runner|assistant|gemini|openai|anthropic|claude|gpt|ollama|groq|mistral|completion)\w{0,20}$/i;
const REQUEST_OBJECT = /^(?:req|request|ctx|context|event|c)$/;
const REQUEST_FIELD = /^(?:body|query|params|headers|cookies|searchParams|rawBody|payload|text|json|formData|param)$/;

/** How far a check may stand before the call that it protects. */
const MAX_STATEMENTS = 200;

const calleeOf = (path: NodePath): NodePath => path.get('callee') as NodePath;
const argumentsOf = (path: NodePath): NodePath[] => path.get('arguments') as NodePath[];
const isCall = (path: NodePath): boolean => path.isCallExpression() || path.isOptionalCallExpression();

/** The names in `a.b.c`, also behind calls and `new`. The first is the object itself. */
function chainOf(path: NodePath | null): string[] {
  const names: string[] = [];
  let current = unwrap(path);
  for (let depth = 0; current && depth < 20; depth++) {
    if (current.isMemberExpression() || current.isOptionalMemberExpression()) {
      names.unshift(propertyName(current) ?? '[]');
      current = unwrap(current.get('object') as NodePath);
    } else if (isCall(current) || current.isNewExpression()) {
      current = unwrap(calleeOf(current));
    } else {
      if (current.isIdentifier()) names.unshift(current.node.name);
      break;
    }
  }
  return names;
}

const functionAt = (path: NodePath | null | undefined): NodePath<t.Function> | null => {
  const value = unwrap(path);
  if (!value) return null;
  if (value.isFunction()) return value as NodePath<t.Function>;
  if (value.isIdentifier()) {
    const binding = value.scope.getBinding(value.node.name)?.path;
    if (binding?.isFunctionDeclaration()) return binding as NodePath<t.Function>;
    if (binding?.isVariableDeclarator()) return functionAt(binding.get('init') as NodePath);
  }
  return null;
};

class AgentAnalyzer {
  private readonly tainted = new Map<Binding, Taint>();
  private readonly safeFields = new Map<Binding, SafeFields>();
  private readonly outsideParameters = new Set<Binding>();
  private readonly numbers = new Map<Binding, number>();
  private readonly bindings: Binding[] = [];

  constructor(
    private readonly report: AgentReport,
    private readonly modules: ReadonlySet<string>,
    private readonly code: string,
  ) {}

  run(ast: t.File): void {
    // Handlers and their parameters first, then values that move from one variable to the next.
    traverse(ast, {
      'CallExpression|OptionalCallExpression|NewExpression': (path: NodePath) => this.findTool(path),
      Function: (path: NodePath) => this.findOutsideParameters(path as NodePath<t.Function>),
    } as Parameters<typeof traverse>[1]);
    for (let pass = 0; pass < 4; pass++) {
      const before = this.tainted.size;
      traverse(ast, {
        VariableDeclarator: (path) => this.assign(path.get('id') as NodePath, path.get('init') as NodePath),
        AssignmentExpression: (path) => this.assign(path.get('left') as NodePath, path.get('right')),
        ForOfStatement: (path) => {
          const left = path.get('left') as NodePath;
          if (left.isVariableDeclaration()) this.assign((left.get('declarations') as NodePath[])[0]?.get('id') as NodePath, path.get('right') as NodePath);
        },
      });
      if (this.tainted.size === before) break;
    }
    traverse(ast, {
      'CallExpression|OptionalCallExpression|NewExpression': (path: NodePath) => {
        this.checkSinks(path);
        this.checkTransport(path);
      },
      ObjectExpression: (path) => this.checkMessage(path),
      ObjectProperty: (path) => {
        const name = propertyName(path);
        if (name && !path.parentPath.isObjectPattern()) this.checkSetting(name, path.get('value') as NodePath);
      },
      VariableDeclarator: (path) => {
        if (t.isIdentifier(path.node.id)) this.checkSetting(path.node.id.name, path.get('init') as NodePath);
      },
      MemberExpression: (path) => {
        const chain = chainOf(path);
        if (chain[0] === 'process' && chain[1] === 'env' && chain.length === 3) this.report.powerful(chain[2] as string, this.lineOf(path.node));
      },
    } as Parameters<typeof traverse>[1]);
  }

  private lineOf(node: t.Node): number {
    const callee = t.isCallExpression(node) || t.isOptionalCallExpression(node) || t.isNewExpression(node) ? node.callee : node;
    const anchor = t.isMemberExpression(callee) || t.isOptionalMemberExpression(callee) ? callee.property : callee;
    return anchor.loc?.start.line ?? node.loc?.start.line ?? 1;
  }

  private numberOf(binding: Binding): string {
    let number = this.numbers.get(binding);
    if (number === undefined) {
      this.numbers.set(binding, (number = this.numbers.size));
      this.bindings.push(binding);
    }
    return String(number);
  }

  /** Names a variable or one of its fields, so that a check of `args.action` does not count for `args.command`. */
  private keyOf(path: NodePath | null): string | null {
    const value = unwrap(path);
    if (value?.isIdentifier()) {
      const binding = value.scope.getBinding(value.node.name);
      return binding ? this.numberOf(binding) : null;
    }
    if (!value?.isMemberExpression() && !value?.isOptionalMemberExpression()) return null;
    const object = this.keyOf(value.get('object') as NodePath);
    return object === null ? null : `${object}.${propertyName(value) ?? '[]'}`;
  }

  // ------------------------------------------------------------------ tools

  /** Finds functions that a model can call, and marks their parameters. */
  private findTool(path: NodePath): void {
    const callee = calleeOf(path);
    const chain = chainOf(callee);
    const name = chain.at(-1) ?? '';
    const args = argumentsOf(path);
    const module = resolveRef(callee)?.module ?? '';

    if (name === 'setRequestHandler') {
      const schema = chainOf(args[0] ?? null).at(-1) ?? '';
      const handler = /CallTool/.test(schema) ? functionAt(args[1]) : null;
      if (handler) this.markParameters(handler, NO_FIELDS);
      return;
    }
    const isTool = path.isNewExpression() ? /^Dynamic(?:Structured)?Tool$/.test(name) : (TOOL_METHODS.has(name) && chain.length > 1) || (AGENT_MODULE.test(module) && /^(?:tool|betaZodTool|defineTool|createTool)$/.test(name));
    if (!isTool) return;
    let handler: NodePath<t.Function> | null = null;
    let fields: SafeFields = NO_FIELDS;
    for (const arg of args) {
      const direct = functionAt(arg);
      if (direct) {
        handler ??= direct;
        continue;
      }
      if (!unwrap(arg)?.isObjectExpression()) {
        fields = this.limitedFields(arg, fields);
        continue;
      }
      for (const key of HANDLER_KEYS) handler ??= this.methodOf(arg, key);
      const schema = SCHEMA_KEYS.map((key) => objectValue(arg, key)).find((value) => value !== null);
      fields = this.limitedFields(schema ?? arg, fields);
    }
    if (handler) this.markParameters(handler, fields);
  }

  /** `execute: async (args) => ...` and `async execute(args) { ... }`. */
  private methodOf(object: NodePath, key: string): NodePath<t.Function> | null {
    const direct = functionAt(objectValue(object, key));
    if (direct) return direct;
    const value = unwrap(object);
    if (!value?.isObjectExpression()) return null;
    const method = (value.get('properties') as NodePath[]).find((property) => property.isObjectMethod() && propertyName(property) === key);
    return (method as NodePath<t.Function> | undefined) ?? null;
  }

  /** Names of the inputs whose schema only allows numbers, fixed values or a pattern. */
  private limitedFields(input: NodePath | null | undefined, known: SafeFields): SafeFields {
    let schema = unwrap(input);
    if (schema?.isIdentifier()) {
      const binding = schema.scope.getBinding(schema.node.name)?.path;
      schema = binding?.isVariableDeclarator() ? unwrap(binding.get('init') as NodePath) : null;
    }
    // z.object({ ... }) and a chain of calls after it.
    for (let depth = 0; schema && isCall(schema) && depth < 10; depth++) {
      const inner = unwrap(argumentsOf(schema)[0]);
      schema = inner?.isObjectExpression() ? inner : unwrap((calleeOf(schema).isMemberExpression() ? calleeOf(schema).get('object') : null) as NodePath | null);
    }
    if (!schema?.isObjectExpression()) return known;
    const properties = unwrap(objectValue(schema, 'properties'));
    const shape = properties?.isObjectExpression() ? properties : schema;
    const fields = new Set(known);
    for (const property of shape.get('properties') as NodePath[]) {
      const name = property.isObjectProperty() ? propertyName(property) : null;
      if (name && this.isLimited(property.get('value') as NodePath)) fields.add(name);
    }
    return fields;
  }

  private isLimited(schema: NodePath): boolean {
    const value = unwrap(schema);
    if (!value) return false;
    if (value.isObjectExpression()) {
      const type = resolveStrings(objectValue(value, 'type'));
      return type.some((name) => LIMITING.has(name)) || (value.get('properties') as NodePath[]).some((property) => LIMITING.has(propertyName(property) ?? '') && propertyName(property) !== 'number');
    }
    if (chainOf(value).some((name) => LIMITING.has(name))) return true;
    // z.array(z.enum([...]))
    return isCall(value) && argumentsOf(value).some((arg) => isCall(unwrap(arg) ?? arg) && this.isLimited(arg));
  }

  private markParameters(handler: NodePath<t.Function>, fields: SafeFields): void {
    // The first parameter is the input. Others hold the context that the framework adds.
    const [first] = handler.get('params') as NodePath[];
    if (first) this.taintPattern(first, { origin: 'input', through: new Set() }, fields);
  }

  private findOutsideParameters(path: NodePath<t.Function>): void {
    for (const parameter of path.get('params') as NodePath[]) {
      for (const name of Object.keys(t.getBindingIdentifiers(parameter.node))) {
        const binding = path.scope.getBinding(name);
        if (binding && (OUTSIDE_NAME.test(name) || OUTSIDE_PARAMETER.test(name))) this.outsideParameters.add(binding);
      }
    }
  }

  // ------------------------------------------------------------ where values go

  /** Marks every variable in a pattern such as `{ path: file, ...rest }`. */
  private taintPattern(pattern: NodePath, taint: Taint, fields: SafeFields): void {
    const visit = (node: t.Node | null | undefined, limited: SafeFields, through: readonly string[]): void => {
      if (!node) return;
      if (t.isIdentifier(node)) {
        const binding = pattern.scope.getBinding(node.name);
        if (!binding || this.tainted.has(binding)) return;
        this.tainted.set(binding, { origin: taint.origin, through: new Set([...through, this.numberOf(binding)]) });
        if (limited.size > 0) this.safeFields.set(binding, limited);
      } else if (t.isAssignmentPattern(node)) visit(node.left, limited, through);
      else if (t.isRestElement(node)) visit(node.argument, limited, through);
      else if (t.isArrayPattern(node)) for (const element of node.elements) visit(element as t.Node | null, NO_FIELDS, through);
      else if (t.isObjectPattern(node)) {
        for (const property of node.properties) {
          if (t.isRestElement(property)) visit(property, limited, through);
          else {
            const key = t.isIdentifier(property.key) ? property.key.name : t.isStringLiteral(property.key) ? property.key.value : '[]';
            if (!limited.has(key)) visit(property.value, NO_FIELDS, through.map((name) => `${name}.${key}`));
          }
        }
      }
    };
    visit(pattern.node, fields, [...taint.through]);
  }

  private assign(target: NodePath | undefined, value: NodePath): void {
    if (!target?.node || !value?.node) return;
    const taint = this.taintOf(value);
    if (!taint) return;
    const parsed = unwrap(value);
    const source = parsed?.isAwaitExpression() ? unwrap(parsed.get('argument')) : parsed;
    // Schema.parse(args) keeps the text, but only the fields that the schema leaves open.
    const fields = source && isCall(source) && /^(?:safe)?[pP]arse(?:Async)?$/.test(chainOf(calleeOf(source)).at(-1) ?? '') ? this.limitedFields(calleeOf(source).get('object') as NodePath, NO_FIELDS) : source?.isIdentifier() ? (this.fieldsOf(source) ?? NO_FIELDS) : NO_FIELDS;
    this.taintPattern(target, taint, fields);
  }

  private fieldsOf(path: NodePath<t.Identifier>): SafeFields | undefined {
    const binding = path.scope.getBinding(path.node.name);
    return binding && this.safeFields.get(binding);
  }

  /** Whether a value contains text that somebody else decides about. */
  private taintOf(input: NodePath | null | undefined, depth = 0): Taint | null {
    const path = unwrap(input);
    if (!path || depth > 14) return null;
    const next = (child: NodePath | null | undefined): Taint | null => this.taintOf(child, depth + 1);
    const any = (children: readonly (NodePath | null | undefined)[]): Taint | null => {
      const found = children.flatMap((child) => next(child) ?? []);
      const [first] = found;
      return first ? { origin: found.find(({ origin }) => origin !== 'outside')?.origin ?? first.origin, through: new Set(found.flatMap(({ through }) => [...through])) } : null;
    };

    if (path.isIdentifier()) {
      const binding = path.scope.getBinding(path.node.name);
      const taint = binding && this.tainted.get(binding);
      if (taint) return taint;
      return (binding && this.outsideParameters.has(binding)) || (binding && OUTSIDE_NAME.test(path.node.name) && binding.kind !== 'module' && !this.isFixedText(binding)) ? { origin: 'outside', through: new Set([this.numberOf(binding as Binding)]) } : null;
    }
    if (path.isTemplateLiteral()) return any(path.get('expressions') as NodePath[]);
    if (path.isBinaryExpression()) return path.node.operator === '+' ? any([path.get('left') as NodePath, path.get('right')]) : null;
    if (path.isLogicalExpression()) return any([path.get('left'), path.get('right')]);
    if (path.isConditionalExpression()) return any([path.get('consequent'), path.get('alternate')]);
    if (path.isAwaitExpression()) return next(path.get('argument'));
    if (path.isSpreadElement()) return next(path.get('argument'));
    if (path.isArrayExpression()) return any(path.get('elements') as NodePath[]);
    if (path.isObjectExpression()) return any((path.get('properties') as NodePath[]).map((property) => (property.isObjectProperty() ? (property.get('value') as NodePath) : property.isSpreadElement() ? property.get('argument') : null)));
    if (path.isMemberExpression() || path.isOptionalMemberExpression()) return this.memberTaint(path, next);
    if (isCall(path)) return this.callTaint(path, next, any);
    return null;
  }

  /** `const question = 'fixed'` is not outside text, whatever its name says. */
  private isFixedText(binding: Binding): boolean {
    return binding.path.isVariableDeclarator() && resolveStrings(binding.path.get('init') as NodePath).length > 0;
  }

  private memberTaint(path: NodePath, next: (child: NodePath) => Taint | null): Taint | null {
    const chain = chainOf(path);
    const last = chain.at(-1) ?? '';
    // The number of characters says nothing about them.
    if (last === 'length' || last === 'size') return null;
    const [root = '', field = ''] = chain;
    if (REQUEST_OBJECT.test(root) && REQUEST_FIELD.test(field) && !this.isKnown(path)) return { origin: 'outside', through: new Set() };
    if (root === 'process' && field === 'argv') return { origin: 'outside', through: new Set() };
    // What a model asks for: toolCall.function.arguments, block.input, toolCall.args.
    if (chain.slice(-2).join('.') === 'function.arguments' || (/^(?:input|args|arguments)$/.test(last) && /^(?:tool_?(?:call|use)|block|part)$/i.test(chain.at(-2) ?? ''))) return { origin: 'model', through: new Set() };
    const object = unwrap(path.get('object') as NodePath);
    if (object?.isIdentifier() && this.fieldsOf(object)?.has(last)) return null;
    const taint = object && next(object);
    if (!taint) return null;
    // Only the field that is used here, unless the value came out of a call.
    const key = this.keyOf(path);
    return key === null ? taint : { origin: taint.origin, through: new Set([key, ...[...taint.through].filter((name) => !key.startsWith(`${name}.`))]) };
  }

  /** In an MCP server, `request` is what the model sent, and not a request from a browser. */
  private isKnown(path: NodePath): boolean {
    let object = unwrap(path);
    while (object?.isMemberExpression() || object?.isOptionalMemberExpression()) object = unwrap(object.get('object') as NodePath);
    const binding = object?.isIdentifier() ? object.scope.getBinding(object.node.name) : undefined;
    return binding !== undefined && this.tainted.has(binding);
  }

  private callTaint(path: NodePath, next: (child: NodePath) => Taint | null, any: (children: readonly NodePath[]) => Taint | null): Taint | null {
    const callee = calleeOf(path);
    const chain = chainOf(callee);
    const name = chain.at(-1) ?? '';
    if (this.isModelCall(path)) return { origin: 'model', through: new Set() };
    if (REQUEST_OBJECT.test(chain[0] ?? '') && chain.slice(1).some((field) => REQUEST_FIELD.test(field)) && !this.isKnown(callee)) return { origin: 'outside', through: new Set() };
    if (chain.at(-2) === 'searchParams' && name === 'get') return { origin: 'outside', through: new Set() };
    if (/^(?:question|prompt)$/.test(name) && chain.length <= 2) return { origin: 'outside', through: new Set() };
    if ((name === 'text' || name === 'json') && chain.length === 2 && this.isFetched(callee)) return { origin: 'outside', through: new Set() };
    // Number('1; rm') is NaN, and a function that is called checkPath checks the path.
    if (/^(?:Number|parseInt|parseFloat|Boolean|BigInt|Date)$/.test(name) || /^(?:includes|has|test|startsWith|endsWith|indexOf|some|every|exec)$/.test(name) || CHECKING_NAME.test(name)) return null;
    if (/^(?:basename|createHash|randomUUID)$/.test(name)) return null;
    const own = callee.isMemberExpression() || callee.isOptionalMemberExpression() ? next(callee.get('object') as NodePath) : null;
    return own ?? any(argumentsOf(path));
  }

  /** `response.text()` after `response = await fetch(...)`. */
  private isFetched(callee: NodePath): boolean {
    if (!callee.isMemberExpression()) return false;
    let source = unwrap(callee.get('object'));
    if (source?.isIdentifier()) {
      const binding = source.scope.getBinding(source.node.name)?.path;
      source = binding?.isVariableDeclarator() ? unwrap(binding.get('init') as NodePath) : null;
    }
    if (source?.isAwaitExpression()) source = unwrap(source.get('argument'));
    return Boolean(source && isCall(source) && /^(?:fetch|got|axios)$/.test(chainOf(calleeOf(source))[0] ?? ''));
  }

  private isModelCall(path: NodePath): boolean {
    const callee = calleeOf(path);
    const chain = chainOf(callee);
    const name = chain.at(-1) ?? '';
    if (/^(?:create|stream|parse)$/.test(name) && chain.slice(-3, -1).some((part) => /^(?:messages|completions|responses)$/.test(part))) return true;
    if (/^(?:generateText|streamText|generateObject)$/.test(name)) return AGENT_MODULE.test(resolveRef(callee)?.module ?? '');
    return /^(?:invoke|call|predict|run|generate|generateContent|chat|complete|sendMessage)$/.test(name) && chain.length > 1 && MODEL_OBJECT.test(chain.at(-2) ?? '');
  }

  // --------------------------------------------------------------- checks

  /** Whether the code looks at the value before it gets here. */
  private isChecked(sink: NodePath, { through }: Taint, use: 'shell' | 'code' | 'sql' | 'file'): boolean {
    if (through.size === 0) return false;
    const mentions = (path: NodePath): boolean => {
      let found = false;
      const visit = (candidate: NodePath): void => {
        if (found || !candidate.isIdentifier() || !candidate.isReferenced()) return;
        let whole: NodePath = candidate;
        while (whole.parentPath && (whole.parentPath.isMemberExpression() || whole.parentPath.isOptionalMemberExpression()) && whole.key === 'object') whole = whole.parentPath;
        const key = this.keyOf(whole);
        // `check(args)` covers args.command, and `args.command.startsWith(...)` looks at args.command.
        if (key !== null) found = [...through].some((name) => name === key || name.startsWith(`${key}.`) || key.startsWith(`${name}.`));
      };
      visit(path);
      path.traverse({ Identifier: visit } as Parameters<NodePath['traverse']>[0]);
      return found;
    };
    const checks = (test: NodePath): boolean => {
      let found = false;
      const visit = (candidate: NodePath): void => {
        if (found) return;
        if (isCall(candidate)) {
          const callee = calleeOf(candidate);
          const name = chainOf(callee).at(-1) ?? '';
          const isArgument = argumentsOf(candidate).some(mentions);
          // ALLOWED.includes(value) compares with a list. value.includes('rm') only looks for one bad word.
          if (/^(?:includes|has|test|some|every|find|indexOf|hasOwn|isInteger)$/.test(name) && isArgument) found = true;
          else if (name === 'match' && mentions(callee)) found = true;
          else if (/^(?:startsWith|relative|isAbsolute)$/.test(name) && use === 'file' && (isArgument || mentions(callee))) found = true;
          else if (CHECKING_NAME.test(name) && (isArgument || mentions(callee))) found = true;
        } else if (candidate.isBinaryExpression()) {
          const { operator } = candidate.node;
          const [left, right] = [candidate.get('left') as NodePath, candidate.get('right')];
          if (operator === 'in' && mentions(left)) found = true;
          else if (/^[!=]==?$/.test(operator)) {
            const pairs: [NodePath, NodePath][] = [[left, right], [right, left]];
            for (const [value, other] of pairs) if ((unwrap(value)?.isIdentifier() || unwrap(value)?.isMemberExpression()) && mentions(value) && (other.isStringLiteral() ? other.node.value !== '' : other.isMemberExpression())) found = true;
          }
        }
      };
      visit(test);
      test.traverse({ enter: visit });
      return found;
    };
    const leaves = (statement: NodePath): boolean => {
      let found = statement.isThrowStatement() || statement.isReturnStatement();
      statement.traverse({
        'ThrowStatement|ReturnStatement|ContinueStatement': () => {
          found = true;
        },
        Function: (inner: NodePath) => inner.skip(),
      } as Parameters<NodePath['traverse']>[0]);
      return found;
    };

    // Code outside of the function that has the variables cannot check them.
    const homes = new Set([...through].map((name) => this.bindings[parseInt(name, 10)]?.scope.block));
    for (let child: NodePath = sink, parent = sink.parentPath; parent && homes.size > 0; child = parent, parent = parent.parentPath) {
      homes.delete(child.node as t.Scopable);
      if ((parent.isIfStatement() || parent.isConditionalExpression()) && child.key !== 'test' && checks(parent.get('test') as NodePath)) return true;
      if (parent.isLogicalExpression() && child.key === 'right' && checks(parent.get('left'))) return true;
      if (parent.isSwitchCase() && mentions(parent.parentPath?.get('discriminant') as NodePath)) return true;
      if (parent.isBlockStatement() || parent.isProgram()) {
        const body = parent.get('body') as NodePath[];
        const index = Number(child.key);
        for (const statement of body.slice(Math.max(0, index - MAX_STATEMENTS), index)) {
          if (statement.isIfStatement() && leaves(statement.get('consequent') as NodePath) && checks(statement.get('test') as NodePath)) return true;
          // await assertInside(ROOT, file);
          if (statement.isExpressionStatement() && checks(statement.get('expression') as NodePath)) return true;
        }
      }
    }
    return false;
  }

  private danger(path: NodePath, value: NodePath | undefined, use: 'shell' | 'code' | 'sql' | 'file', subject: string): void {
    const taint = value && this.taintOf(value);
    if (!taint || taint.origin === 'outside' || this.isChecked(path, taint, use)) return;
    const line = this.lineOf(path.node);
    if (use === 'code') this.report.add('agent/model-output-exec', line, subject);
    else if (use === 'sql') this.report.add('agent/tool-sql', line, subject);
    else if (taint.origin === 'model') this.report.add('agent/model-output-exec', line, subject, use === 'file' ? 'HIGH' : undefined);
    else this.report.add(use === 'shell' ? 'agent/tool-shell' : 'agent/tool-file-write', line, subject);
  }

  private checkSinks(path: NodePath): void {
    const callee = calleeOf(path);
    const ref = resolveRef(callee);
    const chain = chainOf(callee);
    const name = ref?.members.at(-1) ?? chain.at(-1) ?? '';
    const module = ref?.module ?? '';
    const args = argumentsOf(path);

    if (path.isNewExpression()) {
      if (chain.length === 1 && chain[0] === 'Function') this.danger(path, args.at(-1), 'code', 'new Function()');
      if (/^SystemMessage$/.test(name)) this.systemPrompt(args[0], path.node);
      return;
    }
    if (module === '<global>' && ref?.members.length === 1 && name === 'eval') return this.danger(path, args[0], 'code', 'eval()');
    if (module === 'vm' && /^(?:runIn\w+|compileFunction)$/.test(name)) return this.danger(path, args[0], 'code', `vm.${name}()`);
    if (module === 'child_process' || module === 'execa' || module === 'shelljs' || module === 'cross-spawn') return this.checkProcess(path, name, module, args);
    if (chain[0] === 'Bun' && chain[1] === 'spawn') return this.checkProcess(path, 'spawn', 'Bun', args);
    if (FILE_MODULE.test(module) && Object.hasOwn(FILE_WRITES, name)) {
      for (const index of FILE_WRITES[name] as readonly number[]) this.danger(path, args[index], 'file', `${name}()`);
      return;
    }
    if (name === 'fromTemplate' && /^SystemMessagePromptTemplate$/.test(chain.at(-2) ?? '')) return this.systemPrompt(args[0], path.node);
    if (RAW_SQL.has(name) && chain.length > 1) this.checkSql(path, name, args[0]);
    if (this.isModelCall(path) || /^(?:query|generateText|streamText)$/.test(name)) this.checkOptions(args);
  }

  private checkProcess(path: NodePath, name: string, module: string, args: readonly NodePath[]): void {
    const subject = `${name}()`;
    if (/^(?:exec|execSync|execaCommand|execaCommandSync|command)$/.test(name)) return this.danger(path, args[0], 'shell', subject);
    if (!/^(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync|default)$/.test(name) && module !== 'execa' && module !== 'cross-spawn') return;
    // Bun.spawn takes the program and its arguments as one list.
    const list = unwrap(args[0]);
    const [program, ...rest] = list?.isArrayExpression() ? (list.get('elements') as NodePath[]) : [args[0], args[1]];
    this.danger(path, program, 'shell', `${subject} with a program that the model chooses`);
    const hasShell = resolveStrings(program).some((text) => SHELLS.test(text)) || args.some((arg) => unwrap(objectValue(arg, 'shell'))?.isBooleanLiteral({ value: true }));
    if (hasShell) for (const arg of rest) this.danger(path, arg, 'shell', `${subject} in a shell`);
  }

  private checkSql(path: NodePath, name: string, query: NodePath | undefined): void {
    const value = unwrap(query);
    if (!value) return;
    const text = this.fixedText(value);
    const isUnsafe = /Unsafe$/.test(name);
    const named = chainOf(value).at(-1) ?? '';
    const usesDatabase = [...this.modules].some((module) => DATABASE_MODULE.test(module));
    if (SQL_START.test(text) || isUnsafe) this.danger(path, value, 'sql', `${name}() with a query that contains the input`);
    else if ((value.isIdentifier() || value.isMemberExpression()) && SQL_NAME.test(named) && usesDatabase) this.danger(path, value, 'sql', `${name}() runs any query the model writes`);
  }

  /** The constant parts of a text, also of a variable. */
  private fixedText(input: NodePath | null, depth = 0): string {
    const path = unwrap(input);
    if (!path || depth > 8) return '';
    if (path.isStringLiteral()) return path.node.value;
    if (path.isTemplateLiteral()) return path.node.quasis.map((part) => part.value.cooked ?? '').join(' ? ');
    if (path.isBinaryExpression()) return `${this.fixedText(path.get('left') as NodePath, depth + 1)} ${this.fixedText(path.get('right'), depth + 1)}`;
    if (path.isIdentifier()) {
      const binding = path.scope.getBinding(path.node.name)?.path;
      return binding?.isVariableDeclarator() ? this.fixedText(binding.get('init') as NodePath, depth + 1) : '';
    }
    return '';
  }

  // --------------------------------------------------------------- prompts

  private systemPrompt(value: NodePath | null | undefined, at: t.Node): void {
    const taint = value && this.taintOf(value);
    // Text that a tool received or that a model wrote is not yours either.
    if (taint && !this.isChecked(value, taint, 'code')) this.report.add('agent/prompt-injection', value.node?.loc?.start.line ?? this.lineOf(at), taint.origin === 'outside' ? 'text from outside in the system prompt' : 'text from a model in the system prompt');
  }

  /** `{ role: 'system', content: ... }` */
  private checkMessage(path: NodePath<t.ObjectExpression>): void {
    const role = resolveStrings(objectValue(path, 'role'));
    if (role.some((name) => name === 'system' || name === 'developer')) this.systemPrompt(objectValue(path, 'content'), path.node);
  }

  /** Settings of a call to a model, such as `system` and `permissionMode`. */
  private checkOptions(args: readonly NodePath[]): void {
    for (const arg of args) {
      if (!unwrap(arg)?.isObjectExpression()) continue;
      for (const key of ['system', 'instructions', 'systemInstruction', 'systemPrompt']) this.systemPrompt(objectValue(arg, key), arg.node);
      const options = unwrap(objectValue(arg, 'options'));
      if (options?.isObjectExpression()) this.systemPrompt(objectValue(options, 'systemPrompt'), arg.node);
    }
  }

  // -------------------------------------------------------------- settings

  private checkSetting(name: string, value: NodePath): void {
    const node = unwrap(value);
    if (!node?.node) return;
    const line = node.node.loc?.start.line ?? 1;
    if (node.isStringLiteral() || (node.isTemplateLiteral() && node.node.expressions.length === 0)) {
      const text = node.isStringLiteral() ? node.node.value : ((node.node as t.TemplateLiteral).quasis[0]?.value.cooked ?? '');
      this.report.credential(name, text, line, (node.node.start ?? 0) + 1, (node.node.end ?? 0) - 1);
      if (/^permission_?mode$/i.test(name) && text === 'bypassPermissions') this.report.add('agent/broad-access', line, 'the agent never asks for permission');
    } else if (node.isTemplateLiteral()) {
      const start = node.node.quasis[0]?.value.cooked ?? '';
      if (/^[a-z][a-z0-9+]{1,20}:\/\/(?:root|admin|postgres|sa):$/i.test(start)) this.report.add('agent/shared-credential', line, 'connects to the database as its administrator', 'MEDIUM');
    } else if (node.isBooleanLiteral({ value: true }) && /^allowDanger(?:ous|ously)\w{0,30}$/.test(name)) {
      this.report.add('agent/broad-access', line, `${name} is switched on`);
    }
  }

  /** An HTTP server with MCP tools that listens to more than this computer. */
  private checkTransport(path: NodePath): void {
    const chain = chainOf(calleeOf(path));
    if (chain.at(-1) !== 'listen' || chain.length < 2) return;
    if (![...this.modules].some((module) => MCP_MODULE.test(module)) || !/SSEServerTransport|StreamableHTTPServerTransport|httpStream|createMcpExpressApp|WebStandardStreamable/.test(this.code)) return;
    const args = argumentsOf(path).filter((arg) => !functionAt(arg));
    if (args.length === 0) return;
    const options = unwrap(args[0]);
    const host = options?.isObjectExpression() ? objectValue(options, 'host') : args[1];
    const names = resolveStrings(host);
    const isPublic = names.some((name) => /^(?:0\.0\.0\.0|::|\*)$/.test(name));
    // Node.js listens on every network when no host is given. A host that this file does not show is left alone.
    if (!isPublic && host) return;
    const hasLogin = HAS_LOGIN.test(this.code);
    const hasTls = /createSecureServer|https\.createServer|https['"]/.test(this.code);
    const where = isPublic ? 'listens on every network' : 'listens on every network, because listen() has no host';
    if (!hasLogin) this.report.add('agent/insecure-transport', this.lineOf(path.node), `${where}, without a login`, isPublic ? 'HIGH' : 'MEDIUM');
    else if (!hasTls && isPublic) this.report.add('agent/insecure-transport', this.lineOf(path.node), `${where} without TLS. That is fine behind a proxy that adds HTTPS`, 'LOW');
  }
}

/** The packages that a file loads. A quick look at the text, before anything is parsed. */
export function modulesOf(content: string): Set<string> {
  const modules = new Set<string>();
  for (const [, name = ''] of content.matchAll(/(?:\bfrom\s{0,5}|\brequire\(\s{0,5}|\bimport\(?\s{0,5})["']([^"'\n]{1,200})["']/g)) modules.add(name.replace(/^node:/, ''));
  return modules;
}

export const usesAgentPackage = (modules: ReadonlySet<string>): boolean => [...modules].some((name) => AGENT_MODULE.test(name));

/** Checks one JavaScript or TypeScript file. Returns null when it has nothing to do with agents, or does not parse. */
export function auditJavaScript(file: SourceFile): AgentReport | null {
  const modules = modulesOf(file.content);
  if (!usesAgentPackage(modules)) return null;
  const ast = syntaxTree(file.content, file.path);
  if (!ast) return null;
  const report = new AgentReport(file);
  new AgentAnalyzer(report, modules, maskCode(file.content, 'go').text).run(ast);
  return report;
}
