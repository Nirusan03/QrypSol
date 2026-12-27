import { promises as fs } from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import open from 'open';
import type { WrittenReport } from '../reporters/terminal.js';

export interface ReportFile {
  label: string;
  name: string;
  content: string | Buffer;
}

/** Writes reports to a folder, which is created when it is missing. */
export async function writeFiles(outputDir: string, files: readonly ReportFile[]): Promise<WrittenReport[]> {
  await fs.mkdir(outputDir, { recursive: true });
  return Promise.all(
    files.map(async ({ label, name, content }) => {
      const file = path.resolve(outputDir, name);
      await fs.writeFile(file, content);
      const relative = path.relative(process.cwd(), file);
      return { label, path: relative.startsWith('..') ? file : relative };
    }),
  );
}

export async function openReport(file: string): Promise<void> {
  const failed = (): void => console.log(chalk.yellow(`\nCould not open a browser. Open this file yourself: ${file}`));
  try {
    const child = await open(file);
    child.once('error', failed);
  } catch {
    failed();
  }
}
