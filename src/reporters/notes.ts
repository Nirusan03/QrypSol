import type { ScanResult } from '../engine/types.js';

/** Says what the scores do not cover, so a high grade is never mistaken for full coverage. */
export function coverageNotes({ coverage, scores }: ScanResult): string[] {
  const notes: string[] = [];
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
  if (coverage.filesScanned === 0) notes.push('No text files were found, so these scores mean nothing. Check the path.');
  return notes;
}
