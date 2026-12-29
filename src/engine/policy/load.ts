import type { ProjectConfig } from '../config.js';
import { Policy } from './policy.js';
import { parseRules, type RulePack, RulesError } from './rules.js';

export interface PolicyOptions {
  /** Rules from the command line. */
  packs?: readonly RulePack[] | undefined;
  /** What every path in the scan starts with. */
  root?: string;
}

/** Reads the rules file that the settings of a project name. */
export async function projectRules(rulesFile: string, read: (name: string) => Promise<string | null>): Promise<RulePack> {
  const text = await read(rulesFile);
  if (text === null) throw new RulesError(`.qrypsolrc.json names the rules file ${rulesFile}, but there is no such file in the project.`);
  return parseRules(text, rulesFile);
}

/** The rules for one project: the ones it names in its settings, and the ones that were passed in. */
export async function policyFor({ rulesFile }: Pick<ProjectConfig, 'rulesFile'>, read: (name: string) => Promise<string | null>, { packs = [], root = '' }: PolicyOptions = {}): Promise<Policy | undefined> {
  const all = [...(rulesFile === undefined ? [] : [await projectRules(rulesFile, read)]), ...packs];
  return all.length > 0 ? new Policy(all, root) : undefined;
}
