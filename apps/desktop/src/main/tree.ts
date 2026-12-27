import { type FSWatcher, promises as fs, watch } from 'node:fs';
import path from 'node:path';

export interface TreeOptions {
  /** Whether the system can watch a folder with everything in it. */
  native?: boolean;
  /** Folders and files that nobody needs to hear about. Paths are relative, with forward slashes. */
  skip: (name: string) => boolean;
  /** A file or folder was added, changed or removed. */
  onChange: (name: string) => void;
  onError: (error: NodeJS.ErrnoException) => void;
}

/** Reports changes in a folder and everything below it. Returns a function that ends this. */
export async function watchTree(root: string, { native = process.platform !== 'linux', skip, onChange, onError }: TreeOptions): Promise<() => void> {
  if (native) {
    const watcher = watch(root, { recursive: true }, (_, name) => {
      const file = name?.split(path.sep).join('/');
      if (file && !skip(file)) onChange(file);
    });
    watcher.on('error', onError);
    return () => watcher.close();
  }

  // Linux needs a watcher for each folder. Skipped folders get none, which saves thousands in most projects.
  const watchers = new Map<string, FSWatcher>();
  let isOpen = true;

  const forget = (folder: string): void => {
    for (const [name, watcher] of watchers) {
      if (name !== folder && !name.startsWith(`${folder}/`)) continue;
      watcher.close();
      watchers.delete(name);
    }
  };

  /** `isNew` means that the files in it have to be reported, because they came with the folder. */
  const add = async (folder: string, isNew: boolean): Promise<void> => {
    if (!isOpen || watchers.has(folder)) return;
    try {
      const watcher = watch(path.join(root, folder), (_, name) => {
        if (name) void changed(folder ? `${folder}/${name}` : name);
      });
      watcher.on('error', () => forget(folder));
      watchers.set(folder, watcher);
      for (const entry of await fs.readdir(path.join(root, folder), { withFileTypes: true })) {
        const name = folder ? `${folder}/${entry.name}` : entry.name;
        if (skip(name)) continue;
        if (entry.isDirectory()) await add(name, isNew);
        else if (isNew) onChange(name);
      }
    } catch (error) {
      forget(folder);
      // A folder can be gone again before it was read. The root cannot.
      if (folder === '' || (error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  };

  const changed = async (name: string): Promise<void> => {
    if (!isOpen || skip(name)) return;
    const stat = await fs.lstat(path.join(root, name)).catch(() => null);
    if (!stat) forget(name);
    else if (stat.isDirectory()) await add(name, true).catch(onError);
    if (isOpen) onChange(name);
  };

  const close = (): void => {
    isOpen = false;
    for (const watcher of watchers.values()) watcher.close();
    watchers.clear();
  };
  try {
    await add('', false);
  } catch (error) {
    close();
    throw error;
  }
  return close;
}
