import { UserError } from './errors.js';
import { FIX_ONLY_RULES, RULES } from './rules/catalog.js';
import { NestedFilter, PathFilter } from './ignore.js';
import { SEVERITIES, type Severity } from './types.js';

export const CONFIG_FILE = '.qrypsolrc.json';
export const IGNORE_FILE = '.qrypsolignore';

export class ConfigError extends UserError {}

export interface ProjectConfig {
  failOn?: Severity;
  /** Full rule IDs. Patterns such as `web/*` are already expanded. */
  disabledRules: ReadonlySet<string>;
  filter: PathFilter;
  /** File with rules of this project, relative to its folder. */
  rulesFile?: string;
}

export function parseSeverity(value: string): Severity | null {
  return SEVERITIES.find((severity) => severity === value.toUpperCase()) ?? null;
}

const KEYS = ['failOn', 'disabledRuleIds', 'ruleIds', 'exclude', 'rulesFile', '$schema'];

function fail(problem: string): never {
  throw new ConfigError(`${CONFIG_FILE}: ${problem}`);
}

function stringList(value: unknown, key: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) fail(`"${key}" must be a list of strings.`);
  return value as string[];
}

function expandRule(id: string): string[] {
  // Rules from a file are not known here. A wrong name leaves the rule on, which is the safe side.
  if (/^policy\/[a-z0-9][a-z0-9.-]*$/.test(id)) return [id];
  const known = [...Object.keys(RULES), ...FIX_ONLY_RULES];
  if (id.endsWith('/*')) {
    const group = known.filter((rule) => rule.startsWith(id.slice(0, -1)));
    if (group.length > 0) return group;
  } else if (known.includes(id)) {
    return [id];
  }
  const name = id.split('/').pop() ?? id;
  const close = known.filter((rule) => name.length > 2 && rule.includes(name)).slice(0, 3);
  return fail(`there is no rule "${id}".${close.length > 0 ? ` Did you mean ${close.join(' or ')}?` : ' Rule IDs are shown in the fix plan and in the dashboard.'}`);
}

/** The file comes with the project, so it has to be inside of it. */
function rulesFileOf(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  const name = typeof value === 'string' ? value.replace(/^\.\//, '') : '';
  if (name === '' || /^(?:\/|[A-Za-z]:)|\\|\0/.test(name) || name.split('/').includes('..')) fail('"rulesFile" must be the path of a file inside the project, such as "security/rules.yml".');
  return name;
}

/** Strict on purpose: a misspelled key that is silently skipped would leave a gate open. */
export function parseConfig(rcFile: string | null, ignoreFile: string | null): ProjectConfig {
  let raw: Record<string, unknown> = {};
  if (rcFile !== null) {
    try {
      raw = JSON.parse(rcFile) as Record<string, unknown>;
    } catch (error) {
      fail(`not valid JSON. ${(error as Error).message}`);
    }
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) fail('the file must contain one JSON object.');
  }
  for (const key of Object.keys(raw)) if (!KEYS.includes(key)) fail(`unknown setting "${key}". Use failOn, disabledRuleIds, exclude and rulesFile.`);

  const failOn = raw['failOn'] === undefined ? undefined : parseSeverity(String(raw['failOn']));
  if (failOn === null) fail(`"failOn" must be critical, high, medium or low, not ${JSON.stringify(raw['failOn'])}.`);
  const disabled = [...stringList(raw['disabledRuleIds'], 'disabledRuleIds'), ...stringList(raw['ruleIds'], 'ruleIds')];
  const exclude = stringList(raw['exclude'], 'exclude').map((pattern) => {
    if (/\{[^}]*,[^}]*\}/.test(pattern)) fail(`"exclude" uses gitignore patterns, which have no {a,b} groups. Split "${pattern}" into one pattern per entry.`);
    return pattern.replace(/^(!?)\.\//, '$1/');
  });
  const rulesFile = rulesFileOf(raw['rulesFile']);
  return {
    ...(failOn ? { failOn } : {}),
    ...(rulesFile ? { rulesFile } : {}),
    disabledRules: new Set(disabled.flatMap(expandRule)),
    filter: new PathFilter([...exclude, ...(ignoreFile ?? '').split('\n')]),
  };
}

/** The settings of a project inside a workspace. The project can set its own gate, and can only add to the rest. */
export function nestedConfig(own: ProjectConfig, workspace: ProjectConfig, prefix: string): ProjectConfig {
  const failOn = own.failOn ?? workspace.failOn;
  return {
    ...(failOn ? { failOn } : {}),
    ...(own.rulesFile ? { rulesFile: own.rulesFile } : {}),
    disabledRules: new Set([...workspace.disabledRules, ...own.disabledRules]),
    filter: new NestedFilter(own.filter, workspace.filter, prefix),
  };
}
