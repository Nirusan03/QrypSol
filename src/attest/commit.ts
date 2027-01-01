import { parseConfig, CONFIG_FILE, IGNORE_FILE } from '../engine/config.js';
import { classifyPath, decode, isBinary, type LoadedTarget, type LoadedFile, MAX_FILE_BYTES, sizeLimit } from '../engine/walker.js';
import { blobSizes, GuardError, PARTIAL_CLONE, readBlobs, type TreeFile, treeFiles } from '../guard/git.js';

/** Files are read in groups of this size, so a large project does not have to fit into memory. */
const GROUP_BYTES = 32 * 1024 * 1024;

/**
 * The files of a commit, as if they were a folder. What an attestation says is about the commit, so files that were
 * changed since then, or that Git does not know, must not count.
 */
export async function loadCommit(root: string, commit: string, within: string): Promise<LoadedTarget> {
  const prefix = within ? `${within}/` : '';
  const files = treeFiles(root, commit, within).map((file) => ({ ...file, path: file.path.slice(prefix.length) }));
  const sizes = blobSizes(root, [...new Set(files.map(({ id }) => id))]);
  const byPath = new Map(files.map((file) => [file.path, file]));
  const read = async (name: string): Promise<string | null> => {
    const file = byPath.get(name);
    if (!file || (sizes.get(file.id) ?? Infinity) > MAX_FILE_BYTES) return null;
    const data = readBlobs(root, [file.id]).get(file.id);
    return data ? decode(data) : null;
  };
  const config = parseConfig(await read(CONFIG_FILE), await read(IGNORE_FILE));
  const stats = { skippedLarge: 0, skippedBinary: 0, excluded: 0 };

  async function* walk(): AsyncGenerator<LoadedFile> {
    const excluded = new Set<string>();
    let group: TreeFile[] = [];
    let bytes = 0;
    const flush = function* (): Generator<LoadedFile> {
      const blobs = readBlobs(root, [...new Set(group.map(({ id }) => id))]);
      for (const { path, id } of group) {
        const data = blobs.get(id);
        if (!data || isBinary(data)) stats.skippedBinary++;
        else yield { path, content: decode(data) };
      }
      group = [];
      bytes = 0;
    };
    for (const file of [...files].sort((a, b) => (a.path < b.path ? -1 : 1))) {
      if (classifyPath(file.path) !== 'source') continue;
      const ignoredBy = config.filter.ignoredBy(file.path);
      if (ignoredBy !== null) {
        stats.excluded = excluded.add(ignoredBy).size;
        continue;
      }
      const size = sizes.get(file.id);
      // A signature must not hide that a file was never read.
      if (size === undefined) throw new GuardError(PARTIAL_CLONE);
      if (size > sizeLimit(file.path)) {
        stats.skippedLarge++;
        continue;
      }
      group.push(file);
      bytes += size;
      if (bytes > GROUP_BYTES) yield* flush();
    }
    if (group.length > 0) yield* flush();
  }
  return { kind: 'directory', stats, config, root: '', read, files: walk() };
}
