import chalk from 'chalk';
import type { BenchRow, BenchRun, Speed } from '../bench/bench.js';
import { color, heading, remark, textWidth, wrapText } from '../ui/terminal.js';

/** `1,234` or `0.52`, in at most seven characters. */
export function amount(value: number): string {
  if (value >= 100) return Math.round(value).toLocaleString('en-US');
  return value >= 10 ? value.toFixed(1) : value >= 0.1 ? value.toFixed(2) : value.toFixed(3);
}

const NAME = 13;
const COLUMN = 19;
const speed = (value: Speed | undefined): string => (value ? `${amount(value.opsPerSecond).padStart(8)} ${chalk.dim(`${amount(value.latencyMs)} ms`.padStart(9))}` : chalk.dim('-'.padStart(8) + ' '.repeat(10))).concat(' ');
const bytes = (value: number): string => value.toLocaleString('en-US').padStart(7);

function table(title: string, rows: readonly BenchRow[], columns: readonly [string, string, string, string, string]): string[] {
  const [first, second, third, key, output] = columns;
  return [
    heading(title),
    chalk.dim(`  ${''.padEnd(NAME)}${first.padStart(COLUMN - 1)} ${second.padStart(COLUMN - 1)} ${third.padStart(COLUMN - 1)} ${key.padStart(10)} ${output.padStart(10)}`),
    ...rows.map((row) => {
      const name = row.name.padEnd(NAME);
      const sizes = `${bytes(row.publicKeyBytes).padStart(10)} ${bytes(row.outputBytes).padStart(10)}`;
      if (!row.supported) return `  ${chalk.dim(name)}${chalk.dim('not in this Node.js'.padStart((COLUMN - 1) * 3 + 2))} ${chalk.dim(sizes)}`;
      return `  ${row.quantumSafe ? color.good.bold(name) : name}${speed(row.keygen)}${speed(row.sign)}${speed(row.verify)}${sizes}`;
    }),
    '',
  ];
}

const times = (a: number, b: number): string => {
  const factor = a / b;
  return `${factor >= 10 ? Math.round(factor) : factor.toFixed(1)} times`;
};

/** What the numbers mean for a program that has to change. */
function meaning(run: BenchRun): string[] {
  const of = (name: string): BenchRow | undefined => run.rows.find((row) => row.name === name);
  const [ec, mldsa, x25519, mlkem] = [of('ECDSA P-256'), of('ML-DSA-65'), of('X25519'), of('ML-KEM-768')];
  const lines: string[] = [];
  if (ec && mldsa) lines.push(`Size is the price of post-quantum signatures: one ML-DSA-65 signature is ${times(mldsa.outputBytes, ec.outputBytes)} as large as one of ECDSA P-256. Check columns, headers and tokens with a fixed length.`);
  if (mldsa?.verify && ec?.verify) lines.push(`Checking an ML-DSA-65 signature takes ${amount(mldsa.verify.latencyMs)} ms here, and ${amount(ec.verify.latencyMs)} ms with ECDSA P-256.`);
  if (mlkem?.sign && mlkem.verify && x25519?.sign) lines.push(`Agreeing on a key with ML-KEM-768 takes ${amount(mlkem.sign.latencyMs)} ms on one side and ${amount(mlkem.verify.latencyMs)} ms on the other, and ${amount(x25519.sign.latencyMs)} ms on each side with X25519. A hybrid does both, so add them.`);
  return lines;
}

export function renderBench(run: BenchRun, columns?: number): string {
  const width = textWidth(columns);
  const missing = run.rows.filter(({ supported }) => !supported).map(({ name }) => name);
  const out = [
    `${chalk.bold('Measured')} ${run.cpu} ${chalk.dim(`(${run.platform}, Node.js ${run.node}, ${run.library})`)}`,
    chalk.dim('Each number is operations per second, and the average time of one.'),
    '',
    ...table('Signatures', run.rows.filter(({ kind }) => kind === 'signature'), ['new key', 'sign', 'verify', 'key bytes', 'signature']),
    ...table('Key exchange', run.rows.filter(({ kind }) => kind === 'key-exchange'), ['new key', 'one side', 'other side', 'key bytes', 'sent back']),
    ...meaning(run).map((line) => `  ${wrapText(line, width - 2, '  ')}`),
    '',
  ];
  if (missing.length > 0) out.push(remark(`${missing.join(' and ')} ${missing.length === 1 ? 'is' : 'are'} not part of this Node.js (${run.node}), so only the sizes from the standards are shown. To measure ${missing.length === 1 ? 'it' : 'them'}, run this with Node.js 24.7 or later.`, width));
  out.push(remark('One processor core, one message of 57 bytes. A real server spends most of its time on other things, so compare the rows with each other, and not with a server.', width));
  return out.join('\n');
}
