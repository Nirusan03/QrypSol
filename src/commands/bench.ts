import { type BenchRun, runBenchmark } from '../bench/bench.js';
import { renderBench } from '../reporters/bench.js';
import { banner } from '../reporters/terminal.js';
import { startSpinner } from './spinner.js';

export interface BenchCommandOptions {
  json?: boolean;
  /** Milliseconds for each operation. */
  duration: number;
}

export async function runBench({ json, duration }: BenchCommandOptions): Promise<void> {
  // Only the numbers, so that another program can read them.
  if (!json) console.log(banner());
  const spinner = startSpinner('Measuring');
  let run: BenchRun;
  try {
    run = await runBenchmark({
      durationMs: duration,
      onProgress: (name) => {
        spinner.text = `Measuring ${name}`;
      },
    });
  } finally {
    spinner.stop();
  }
  console.log(json ? JSON.stringify(run, null, 2) : renderBench(run, process.stdout.columns));
}
