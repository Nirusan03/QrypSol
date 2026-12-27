import { UserError } from '../engine/errors.js';
import { stripControl } from '../engine/text.js';
import { findExplanations } from '../explain/index.js';
import { renderExplanation, renderTopicList } from '../reporters/explain.js';
import { banner, command } from '../ui/terminal.js';

export function runExplain(words: readonly string[]): void {
  const query = words.join(' ');
  const matches = findExplanations(query);
  if (query && matches.length === 0) throw new UserError(`QrypSol has nothing about ${stripControl(query)}. To see every topic, run: ${command('explain')}`);
  console.log(banner());
  console.log(query ? renderExplanation(matches, process.stdout.columns) : renderTopicList(process.stdout.columns));
}
