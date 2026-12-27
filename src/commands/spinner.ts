import ora, { type Ora } from 'ora';

/**
 * Shows progress in a terminal. In a file or pipe it stays silent, or prints the text once with `announce`.
 * The same goes for terminals that report no width, as in some containers, because the spinner would never stop printing there.
 */
export function startSpinner(text: string, { announce = false } = {}): Ora {
  const canMove = Boolean(process.stderr.isTTY && process.stderr.columns);
  return ora({ text, discardStdin: false, isSilent: !canMove && !announce, ...(canMove ? {} : { isEnabled: false }) }).start();
}
