import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { startSpinner } from '../src/commands/spinner.js';

const { isTTY, columns, cursorTo, clearLine, moveCursor } = process.stderr;
const set = (values: object): object => Object.assign(process.stderr, values);
let written: string[];
beforeEach(() => {
  written = [];
  vi.spyOn(process.stderr, 'write').mockImplementation((text) => written.push(String(text)) > 0);
  // A test runner has no real terminal, and only terminals have these.
  set({ cursorTo: () => true, clearLine: () => true, moveCursor: () => true });
});
afterEach(() => {
  vi.restoreAllMocks();
  set({ isTTY, columns, cursorTo, clearLine, moveCursor });
});

describe('startSpinner', () => {
  // Some containers and CI systems report a terminal that is 0 columns wide. The spinner would then print line breaks forever.
  it.each([
    [true, 0, true],
    [false, 80, true],
    [true, 80, false],
  ])('with a terminal: %s, and %i columns, is silent: %s', (tty, width, silent) => {
    set({ isTTY: tty, columns: width });
    const spinner = startSpinner('Working');
    expect(spinner.isSilent).toBe(silent);
    spinner.stop();
    if (silent) expect(written).toEqual([]);
  });

  it('can print its text once where it cannot move', () => {
    set({ isTTY: true, columns: 0 });
    const spinner = startSpinner('Scanning', { announce: true });
    spinner.text = 'Scanning 5 files';
    spinner.stop();
    expect(written).toEqual(['- Scanning\n']);
  });
});
