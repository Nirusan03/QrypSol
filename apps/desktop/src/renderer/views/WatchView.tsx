import { Eye } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import type { Target, WatchState } from '../../shared/api.js';
import { plural, since, when } from '../format.js';
import { Failure, Header, Mark } from '../parts.js';

const isMac = navigator.userAgent.includes('Mac');

export function WatchView({ watch, project }: { watch: WatchState; project: Target | null }): ReactNode {
  const [error, setError] = useState<string | null>(null);
  const start = async (target: Target | null): Promise<void> => {
    if (!target) return;
    setError(null);
    const outcome = await window.qrypsol.startWatch(target.path);
    if (outcome.status === 'failed') setError(outcome.message);
  };
  const isOn = watch.status !== 'off';
  const folder = project?.kind === 'folder' ? project : null;
  const chooseOther = (): Promise<void> => window.qrypsol.chooseFolder().then(start);
  const toggle = (): Promise<unknown> => (isOn ? window.qrypsol.stopWatch() : folder ? start(folder) : chooseOther());
  const problem = error ?? (watch.status === 'off' ? watch.message : watch.status === 'on' ? watch.error : undefined);
  return (
    <div className="flex h-full flex-col">
      <Header title="Watch folder" detail="Checks each file at the moment you save it" />
      <div className="min-h-0 flex-1 space-y-7 overflow-y-auto p-7">
        <section aria-labelledby="watch" className="panel flex items-center gap-6 p-6">
          <div className="min-w-0 flex-1">
            <h2 id="watch" className="text-[17px] font-bold tracking-[-0.008em]">
              {watch.status === 'on' ? `Watching ${watch.target.name}` : watch.status === 'starting' ? `Reading ${watch.target.name}` : 'Watch a folder while you work'}
            </h2>
            <p className="mt-1 max-w-[70ch] text-ink-2">
              {watch.status === 'on'
                ? `${plural(watch.checked, 'saved file')} checked ${since(watch.since)}. This goes on in the ${isMac ? 'menu bar' : 'system tray'} when you close the window, and ends when you quit QrypSol.`
                : 'You get a notification when a file that you save adds a leaked key or weak cryptography. Old problems stay quiet.'}
            </p>
          </div>
          {!isOn && folder && (
            <button type="button" className="button" onClick={() => void chooseOther()}>
              Other folder
            </button>
          )}
          <button type="button" role="switch" aria-checked={isOn} aria-label={folder && !isOn ? `Watch ${folder.name}` : 'Watch folder'} onClick={() => void toggle()} className="flex items-center gap-3 rounded-md py-1 pl-1">
            {!isOn && folder && <span className="max-w-48 truncate font-semibold">{folder.name}</span>}
            <span className={`h-[26px] w-[46px] rounded-full border p-[3px] transition-colors ${isOn ? 'border-brand bg-brand' : 'border-edge bg-sunken'}`}>
              <span className={`block size-[18px] rounded-full transition-transform ${isOn ? 'translate-x-5 bg-on-brand' : 'bg-edge'}`} />
            </span>
          </button>
        </section>
        {problem && <Failure message={problem} />}
        {watch.status === 'on' && (
          <section aria-labelledby="alerts">
            <h2 id="alerts" className="mb-2 text-[15px] font-semibold">
              New problems
            </h2>
            {watch.alerts.length === 0 ? (
              <p className="flex items-center gap-2.5 text-ink-2">
                <Eye className="size-4 text-good" aria-hidden="true" />
                No new problems so far. Save a file, and QrypSol looks at it.
              </p>
            ) : (
              <ul className="panel divide-y divide-line">
                {watch.alerts.map(({ id, at, file, line, title, severity }) => (
                  <li key={id} className="grid grid-cols-[14px_minmax(0,1fr)_minmax(0,auto)_auto] items-center gap-4 px-5 py-3">
                    <Mark severity={severity} />
                    <span className="truncate font-semibold">{title}</span>
                    <span className="text truncate font-mono text-xs text-ink-2">
                      {file}:{line}
                    </span>
                    <span className="text-xs text-ink-2">{when(at)}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}
      </div>
    </div>
  );
}
