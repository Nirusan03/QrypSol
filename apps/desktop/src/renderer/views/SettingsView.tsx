import { Monitor, Moon, Sun } from 'lucide-react';
import type { ReactNode } from 'react';
import type { LinkName, Settings, Theme } from '../../shared/api.js';
import { Header } from '../parts.js';

const THEMES: { id: Theme; label: string; icon: typeof Sun }[] = [
  { id: 'system', label: 'Like the system', icon: Monitor },
  { id: 'light', label: 'Light', icon: Sun },
  { id: 'dark', label: 'Dark', icon: Moon },
];

/** The three choices, also on the welcome screen. */
export const ThemeChoice = ({ theme, onTheme }: { theme: Theme; onTheme: (theme: Theme) => void }): ReactNode => (
  <div role="radiogroup" aria-label="Colours" className="inline-flex gap-1 rounded-[10px] border border-line bg-sunken p-1">
    {THEMES.map(({ id, label, icon: Icon }) => (
      <button key={id} type="button" role="radio" aria-checked={theme === id} onClick={() => onTheme(id)} className={`flex h-8 items-center gap-2 rounded-lg px-3.5 font-medium ${theme === id ? 'bg-surface text-ink shadow-[0_0_0_1px_var(--edge)]' : 'text-ink-2 hover:text-ink'}`}>
        <Icon className="size-4" aria-hidden="true" />
        {label}
      </button>
    ))}
  </div>
);

const LINKS: { name: LinkName; label: string }[] = [
  { name: 'website', label: 'Website and documentation' },
  { name: 'repository', label: 'Source code' },
  { name: 'problems', label: 'Report a problem' },
];

const Row = ({ title, about, children }: { title: string; about: string; children: ReactNode }): ReactNode => (
  <section className="flex items-center justify-between gap-8 py-6">
    <div>
      <h2 className="text-[15px] font-semibold">{title}</h2>
      <p className="mt-0.5 max-w-[60ch] text-ink-2">{about}</p>
    </div>
    <div className="shrink-0">{children}</div>
  </section>
);

export function SettingsView({ settings, onTheme, onGuide }: { settings: Settings; onTheme: (theme: Theme) => void; onGuide: () => void }): ReactNode {
  return (
    <div className="flex h-full flex-col">
      <Header title="Settings" />
      <div className="min-h-0 flex-1 overflow-y-auto px-7">
        <div className="max-w-[860px] divide-y divide-line">
          <Row title="Colours" about="Light, dark, or whatever your system uses at the moment.">
            <ThemeChoice theme={settings.theme} onTheme={onTheme} />
          </Row>
          <Row title="Guide" about="A short tour with an example project. It shows what each part of the app is for.">
            <button type="button" className="button" onClick={onGuide}>
              Show the guide again
            </button>
          </Row>
          <Row title="Your data" about="Everything stays on this computer. The app keeps the paths, dates and grades of your scans, and no code. It has no account and sends no statistics. Only the server check uses the network, and only for the address you type.">
            <span />
          </Row>
          <Row title={`QrypSol ${settings.version}`} about="Free and open source, under the MIT licence.">
            <div className="flex flex-col items-end gap-1.5">
              {LINKS.map(({ name, label }) => (
                <button key={name} type="button" className="link" onClick={() => void window.qrypsol.openLink(name)}>
                  {label}
                </button>
              ))}
            </div>
          </Row>
        </div>
      </div>
    </div>
  );
}
