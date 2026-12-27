import { promises as fs } from 'node:fs';
import path from 'node:path';
import { type SavedSettings, THEMES } from '../shared/api.js';

export const DEFAULTS: SavedSettings = { theme: 'system', guideDone: false };

/** The file can be edited or damaged, so only known values come back. */
export function readSettings(value: unknown): SavedSettings {
  const { theme, guideDone } = (value ?? {}) as Partial<SavedSettings>;
  return { theme: THEMES.find((name) => name === theme) ?? DEFAULTS.theme, guideDone: guideDone === true };
}

/** What the user chose, in one small JSON file. */
export class SettingsStore {
  private settings: Promise<SavedSettings> | undefined;
  private saved: Promise<unknown> = Promise.resolve();

  constructor(private readonly file: string) {}

  get(): Promise<SavedSettings> {
    this.settings ??= fs.readFile(this.file, 'utf8').then(
      (text) => {
        try {
          return readSettings(JSON.parse(text));
        } catch {
          return DEFAULTS;
        }
      },
      () => DEFAULTS,
    );
    return this.settings;
  }

  /** One change at a time. A disk that is full must not take the choice away from the running app. */
  async change(part: Partial<SavedSettings>): Promise<SavedSettings> {
    const next = this.saved.then(async () => {
      const settings = readSettings({ ...(await this.get()), ...part });
      this.settings = Promise.resolve(settings);
      await fs.mkdir(path.dirname(this.file), { recursive: true }).catch(() => undefined);
      await fs.writeFile(this.file, `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 }).catch(() => undefined);
      return settings;
    });
    this.saved = next;
    return next;
  }
}
