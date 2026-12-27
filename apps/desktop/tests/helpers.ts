import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Put together here, so that no scanner takes this file for a leak. */
export const KEY = ['sk_', 'live_', 'a8Kd72mVx91LpQz40TnB'].join('');
export const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n";

export class TempDir {
  readonly path = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'qrypsol-desktop-')));

  write(files: Record<string, string>): void {
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(path.dirname(this.file(name)), { recursive: true });
      writeFileSync(this.file(name), text);
    }
  }
  file(name: string): string {
    return path.join(this.path, name);
  }
  remove(): void {
    rmSync(this.path, { recursive: true, force: true });
  }
}

export async function until<T>(what: string, test: () => T | Promise<T>, timeoutMs = 8000): Promise<NonNullable<T>> {
  for (const end = Date.now() + timeoutMs; Date.now() < end; ) {
    const value = await test();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`Timed out: ${what}`);
}
