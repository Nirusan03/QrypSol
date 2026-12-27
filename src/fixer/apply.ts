import path from 'node:path';
import { scan, type ScanRun } from '../engine/index.js';
import { type Patch, patchesFor, type Problem, type Workspace } from './plan.js';
import { applyPatches, BACKUP_DIR } from './snapshot.js';
import type { Fix } from './types.js';

export interface FixRun {
  patches: Patch[];
  /** Files that were left alone, with the reason. */
  problems: Problem[];
  /** Fixes that nobody accepted, because they need a review. */
  waiting: number;
  /** Set when files were changed. */
  change?: { before: ScanRun; after: ScanRun; /** Folder with the originals, from the project. */ backup: string };
}

/** Applies the accepted fixes with a backup, and scans the project before and after. */
export async function applyFixes({ root, plan, problems }: Workspace, accept: (fix: Fix) => boolean): Promise<FixRun> {
  const selected = patchesFor(plan, accept);
  const waiting = plan.files.flatMap(({ fixes }) => fixes).filter((fix) => fix.tier !== 'safe' && !accept(fix)).length;
  const run: FixRun = { patches: selected.patches, problems: [...problems, ...selected.problems], waiting };
  if (run.patches.length === 0) return run;
  const before = await scan(root);
  const stamp = await applyPatches(root, run.patches);
  return { ...run, change: { before, after: await scan(root), backup: path.posix.join(BACKUP_DIR, stamp) } };
}
