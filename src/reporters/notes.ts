import { stripControl } from '../engine/text.js';
import type { ScanResult } from '../engine/types.js';

/** Says what the scores do not cover, so a high grade is never mistaken for full coverage. */
export function coverageNotes({ coverage, scores, compliance, infrastructure }: ScanResult): string[] {
  const notes: string[] = [];
  if (coverage.since !== undefined) notes.push(`Only changes since ${stripControl(coverage.since)} were checked. The scores rate these changes, not the whole project.`);
  if (coverage.baseline) {
    const { known, fixed } = coverage.baseline;
    if (known > 0) notes.push(`${known === 1 ? '1 known finding is' : `${known} known findings are`} in the baseline and not listed here. The scores still count ${known === 1 ? 'it' : 'them'}.`);
    if (fixed > 0 && known > 0) notes.push(`${fixed} ${fixed === 1 ? 'finding' : 'findings'} from the baseline no longer ${fixed === 1 ? 'occurs' : 'occur'}. Run qrypsol baseline create to remove ${fixed === 1 ? 'it' : 'them'}, so ${fixed === 1 ? 'it' : 'they'} cannot come back unseen.`);
    if (fixed > 0 && known === 0) notes.push('No finding of the baseline occurs in this scan. If you did not fix them all, check that the baseline was created for the same folder.');
  }
  if (coverage.policy) {
    const { packs, cutLines, stopped } = coverage.policy;
    const count = packs.reduce((sum, { rules }) => sum + rules, 0);
    notes.push(`${count === 1 ? '1 rule' : `${count} rules`} from ${packs.map(({ source }) => stripControl(source)).join(', ')} ran as well. Their findings count for --fail-on, but not for the grades.`);
    if (cutLines.length > 0) notes.push(`Those rules read only the first 2000 characters of very long lines, in ${stripControl(cutLines[0] as string)}${cutLines.length > 1 ? ` and ${cutLines.length - 1} more` : ''}.`);
    if (stopped.length > 0) notes.push(`Took too long and was stopped: ${stopped.slice(0, 3).map(stripControl).join(', ')}${stopped.length > 3 ? ` and ${stopped.length - 3} more` : ''}. Make the pattern more specific.`);
  }
  const unsupported = Object.entries(coverage.secretsOnly).sort((a, b) => b[1] - a[1]);
  if (unsupported.length > 0) {
    const kinds = unsupported.map(([ext, total]) => `${total} ${ext}`).join(', ');
    notes.push(
      `Cryptography was not analysed in ${kinds} ${unsupported.length === 1 && unsupported[0]?.[1] === 1 ? 'file' : 'files'}. Those were checked for secrets only, so the quantum score of ${scores.quantum.score} does not cover them.`,
    );
  }
  if (coverage.parseFailures.length > 0) {
    const [first, ...rest] = coverage.parseFailures;
    notes.push(`Could not parse ${first}${rest.length > 0 ? ` and ${rest.length} more` : ''}. Simpler line rules were used instead.`);
  }
  if (coverage.skippedLarge > 0) notes.push(`Skipped ${coverage.skippedLarge} ${coverage.skippedLarge === 1 ? 'file' : 'files'} larger than 2 MB.`);
  if (coverage.excluded > 0) notes.push(`${coverage.excluded === 1 ? '1 file or folder was' : `${coverage.excluded} files or folders were`} excluded by this project's settings.`);
  if (coverage.suppressed > 0) notes.push(`${coverage.suppressed === 1 ? '1 finding is' : `${coverage.suppressed} findings are`} hidden by qrypsol-ignore comments.`);
  if (coverage.disabledRules.length > 0) notes.push(`Turned off in .qrypsolrc.json: ${coverage.disabledRules.join(', ')}.`);
  const extra = compliance ? (infrastructure?.findings.length ?? 0) : 0;
  if (extra > 0) notes.push(`${extra === 1 ? '1 finding' : `${extra} findings`} in infrastructure files ${extra === 1 ? 'counts' : 'count'} for compliance, but not for the scores. Run qrypsol harden to see how to fix ${extra === 1 ? 'it' : 'them'}.`);
  if (coverage.filesScanned === 0) notes.push('No text files were found, so these scores mean nothing. Check the path.');
  return notes;
}
