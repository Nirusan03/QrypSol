import { Eye, EyeOff, Trash2 } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import type { HistoryEntry, Target, WatchState } from '../../shared/api.js';
import { groupBy, plural, SEVERITIES, SEVERITY_LABEL, since, when } from '../format.js';
import { Failure, Header, Mark, toneOf } from '../parts.js';

interface Props {
  history: readonly HistoryEntry[];
  watch: WatchState;
  project: Target | null;
  onHistory: (entries: HistoryEntry[]) => void;
  onOpen: (target: Target) => void;
}

export function HistoryView({ history, watch, project, onHistory, onOpen }: Props): ReactNode {
  const [isConfirming, setConfirming] = useState(false);
  const clear = async (): Promise<void> => {
    onHistory(await window.qrypsol.clearHistory());
    setConfirming(false);
  };
  return (
    <div className="flex h-full flex-col">
      <Header title="History and watch">
        {history.length > 0 &&
          (isConfirming ? (
            <>
              <button type="button" className="button text-critical" onClick={() => void clear()}>
                Delete all {history.length}
              </button>
              <button type="button" className="button" onClick={() => setConfirming(false)}>
                Keep them
              </button>
            </>
          ) : (
            <button type="button" className="button" onClick={() => setConfirming(true)}>
              <Trash2 aria-hidden="true" />
              Clear history
            </button>
          ))}
      </Header>
      <div className="min-h-0 flex-1 space-y-8 overflow-y-auto p-6">
        <Watch watch={watch} project={project ?? history.find(({ target }) => target.kind === 'folder')?.target ?? null} />
        <section aria-labelledby="scans">
          <h2 id="scans" className="mb-2 text-base font-semibold">
            Scans
          </h2>
          {history.length === 0 ? (
            <p className="text-dim">Your scans will appear here, so you can see how the grades of a project change. Only grades and counts are kept.</p>
          ) : (
            <div className="space-y-4">
              {groupBy(history, ({ target }) => target.path).map(([path, entries]) => (
                <Project key={path} entries={entries} onOpen={onOpen} onRemove={async (id) => onHistory(await window.qrypsol.removeHistory(id))} />
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function Watch({ watch, project }: { watch: WatchState; project: Target | null }): ReactNode {
  const [error, setError] = useState<string | null>(null);
  const start = async (target: Target | null): Promise<void> => {
    if (!target) return;
    setError(null);
    const outcome = await window.qrypsol.startWatch(target.path);
    if (outcome.status === 'failed') setError(outcome.message);
  };
  const isOn = watch.status !== 'off';
  const folder = project?.kind === 'folder' ? project : null;
  const toggle = (): Promise<unknown> => (isOn ? window.qrypsol.stopWatch() : folder ? start(folder) : window.qrypsol.chooseFolder().then(start));
  return (
    <section aria-labelledby="watch" className="panel p-5">
      <div className="flex items-start gap-4">
        {isOn ? <Eye className="mt-0.5 size-5 text-good" aria-hidden="true" /> : <EyeOff className="mt-0.5 size-5 text-faint" aria-hidden="true" />}
        <div className="min-w-0 flex-1">
          <h2 id="watch" className="text-base font-semibold">
            {watch.status === 'on' ? `Watching ${watch.target.name}` : watch.status === 'starting' ? `Reading ${watch.target.name}` : 'Watch a folder'}
          </h2>
          <p className="max-w-[70ch] text-dim">
            {watch.status === 'on'
              ? `${plural(watch.checked, 'saved file')} checked ${since(watch.since)}. This goes on in the ${navigator.userAgent.includes('Mac') ? 'menu bar' : 'system tray'} when you close the window, and ends when you quit QrypSol.`
              : 'Checks each file when you save it, and sends a notification when it adds a critical secret or weak cryptography.'}
          </p>
        </div>
        {!isOn && folder && (
          <button type="button" className="button" onClick={() => void window.qrypsol.chooseFolder().then(start)}>
            Other folder
          </button>
        )}
        <button type="button" role="switch" aria-checked={isOn} aria-label={folder && !isOn ? `Watch ${folder.name}` : 'Watch folder'} onClick={() => void toggle()} className="flex items-center gap-2.5 rounded-md py-1 pl-1">
          {!isOn && folder && <span className="max-w-40 truncate font-medium">{folder.name}</span>}
          <span className={`h-6 w-11 rounded-full p-0.5 transition-colors ${isOn ? 'bg-good' : 'bg-raised'}`}>
            <span className={`block size-5 rounded-full bg-ink transition-transform ${isOn ? 'translate-x-5' : ''}`} />
          </span>
        </button>
      </div>
      {(error ?? (watch.status === 'off' ? watch.message : watch.status === 'on' ? watch.error : undefined)) && (
        <div className="mt-4">
          <Failure message={(error ?? (watch.status === 'off' ? watch.message : watch.status === 'on' ? watch.error : '')) as string} />
        </div>
      )}
      {watch.status === 'on' && (
        <div className="mt-4 border-t border-line pt-4">
          {watch.alerts.length === 0 ? (
            <p className="text-dim">No new problems so far.</p>
          ) : (
            <ul className="space-y-1.5">
              {watch.alerts.map(({ id, at, file, line, title, severity }) => (
                <li key={id} className="grid grid-cols-[14px_minmax(0,1fr)_minmax(0,auto)_auto] items-center gap-3">
                  <Mark severity={severity} />
                  <span className="truncate font-medium">{title}</span>
                  <span className="truncate font-mono text-xs text-dim">
                    {file}:{line}
                  </span>
                  <span className="text-xs text-dim">{when(at)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

/** Newest first in, oldest on the left out. */
function Trend({ entries }: { entries: readonly HistoryEntry[] }): ReactNode {
  const points = entries.slice(0, 20).reverse();
  const x = (index: number): number => 6 + (index / Math.max(1, points.length - 1)) * 148;
  const y = (score: number): number => 38 - (score / 100) * 32;
  const line = (area: 'security' | 'quantum'): string => points.map(({ scores }, index) => `${x(index).toFixed(1)},${y(scores[area].score).toFixed(1)}`).join(' ');
  const first = points[0];
  const last = points.at(-1);
  if (!first || !last) return null;
  const say = (area: 'security' | 'quantum'): string => `${first.scores[area].score} to ${last.scores[area].score}`;
  return (
    <figure className="flex items-center gap-4">
      <svg viewBox="0 0 160 44" className="h-11 w-40" role="img" aria-label={`Security from ${say('security')}, quantum from ${say('quantum')}, over ${points.length} scans`}>
        <line x1="6" x2="154" y1="38" y2="38" className="stroke-line" />
        <polyline points={line('security')} fill="none" className="stroke-accent" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
        <polyline points={line('quantum')} fill="none" className="stroke-dim" strokeWidth="2" strokeDasharray="1 4" strokeLinejoin="round" strokeLinecap="round" />
        <circle cx={x(points.length - 1)} cy={y(last.scores.security.score)} r="3.5" className="fill-accent" />
        <circle cx={x(points.length - 1)} cy={y(last.scores.quantum.score)} r="3.5" className="fill-dim" />
      </svg>
      <figcaption className="space-y-0.5 text-xs">
        <span className="flex items-center gap-2">
          <span className="w-4 border-t-2 border-accent" aria-hidden="true" />
          Security
        </span>
        <span className="flex items-center gap-2 text-dim">
          <span className="w-4 border-t-2 border-dotted border-dim" aria-hidden="true" />
          Quantum
        </span>
      </figcaption>
    </figure>
  );
}

const VISIBLE = 5;

function Project({ entries, onOpen, onRemove }: { entries: HistoryEntry[]; onOpen: (target: Target) => void; onRemove: (id: string) => Promise<void> }): ReactNode {
  const [showAll, setShowAll] = useState(false);
  const [latest] = entries as [HistoryEntry, ...HistoryEntry[]];
  const { target } = latest;
  const change = (area: 'security' | 'quantum', index: number): ReactNode => {
    const now = entries[index]?.scores[area];
    const before = entries[index + 1]?.scores[area];
    if (!now) return null;
    const difference = before ? now.score - before.score : 0;
    return (
      <span className="tabular-nums">
        <b className={`inline-block w-6 ${toneOf(now.score)}`}>{now.grade}</b> {now.score}
        {difference !== 0 && <span className={`ml-1.5 text-xs ${difference > 0 ? 'text-good' : 'text-critical'}`}>{difference > 0 ? `+${difference}` : `−${-difference}`}</span>}
      </span>
    );
  };
  return (
    <article className="panel">
      <div className="flex items-center gap-4 px-5 py-3">
        <div className="min-w-0 flex-1">
          <h3 className="truncate font-semibold">{target.name}</h3>
          <p className="truncate text-xs text-dim" title={target.path}>
            {target.path}
          </p>
        </div>
        {entries.length > 1 && <Trend entries={entries} />}
        <button type="button" className="button" onClick={() => onOpen(target)}>
          Scan again
        </button>
      </div>
      <table className="w-full table-fixed text-left">
        <thead className="text-xs text-dim">
          <tr className="[&>*]:px-5 [&>*]:py-1.5 [&>*]:font-medium">
            <th scope="col">Scanned</th>
            <th scope="col">Security</th>
            <th scope="col">Quantum</th>
            <th scope="col">Findings</th>
            <th scope="col" className="w-16">
              <span className="sr-only">Delete</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {entries.slice(0, showAll ? entries.length : VISIBLE).map((entry, index) => (
            <tr key={entry.id} className="border-t border-line [&>*]:px-5 [&>*]:py-2">
              <td>{when(entry.scannedAt)}</td>
              <td>{change('security', index)}</td>
              <td>{change('quantum', index)}</td>
              <td>
                <span className="flex gap-3 tabular-nums">
                  {SEVERITIES.map((severity) => (
                    <span key={severity} className="flex items-center gap-1.5" title={SEVERITY_LABEL[severity]}>
                      <Mark severity={severity} />
                      <span className="sr-only">{SEVERITY_LABEL[severity]}</span>
                      {entry.counts[severity]}
                    </span>
                  ))}
                </span>
              </td>
              <td>
                <button type="button" className="rounded p-1 text-faint hover:bg-raised hover:text-ink" aria-label={`Delete the scan of ${when(entry.scannedAt)}`} onClick={() => void onRemove(entry.id)}>
                  <Trash2 className="size-4" aria-hidden="true" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {entries.length > VISIBLE && !showAll && (
        <button type="button" className="px-5 py-2.5 text-accent hover:underline" onClick={() => setShowAll(true)}>
          Show {entries.length - VISIBLE} more
        </button>
      )}
    </article>
  );
}
