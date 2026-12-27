import { Trash2 } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import type { HistoryEntry, Target } from '../../shared/api.js';
import { groupBy, SEVERITIES, SEVERITY_LABEL, when } from '../format.js';
import { Empty, Header, Mark, toneOf } from '../parts.js';

interface Props {
  history: readonly HistoryEntry[];
  onHistory: (entries: HistoryEntry[]) => void;
  onOpen: (target: Target) => void;
}

export function HistoryView({ history, onHistory, onOpen }: Props): ReactNode {
  const [isConfirming, setConfirming] = useState(false);
  const clear = async (): Promise<void> => {
    onHistory(await window.qrypsol.clearHistory());
    setConfirming(false);
  };
  return (
    <div className="flex h-full flex-col">
      <Header title="History" detail="Dates, grades and counts of your scans. Code and findings are never kept.">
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
      {history.length === 0 ? (
        <Empty title="No scans yet">Your scans will appear here, so you can see how the grades of a project change over time.</Empty>
      ) : (
        <div className="min-h-0 flex-1 space-y-6 overflow-y-auto p-7">
          {groupBy(history, ({ target }) => target.path).map(([path, entries]) => (
            <Project key={path} entries={entries} onOpen={onOpen} onRemove={async (id) => onHistory(await window.qrypsol.removeHistory(id))} />
          ))}
        </div>
      )}
    </div>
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
        <polyline points={line('security')} fill="none" className="stroke-brand" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
        <polyline points={line('quantum')} fill="none" className="stroke-ink-2" strokeWidth="2" strokeDasharray="1 4" strokeLinejoin="round" strokeLinecap="round" />
        <circle cx={x(points.length - 1)} cy={y(last.scores.security.score)} r="3.5" className="fill-brand" />
        <circle cx={x(points.length - 1)} cy={y(last.scores.quantum.score)} r="3.5" className="fill-ink-2" />
      </svg>
      <figcaption className="space-y-0.5 text-xs">
        <span className="flex items-center gap-2">
          <span className="w-4 border-t-2 border-brand" aria-hidden="true" />
          Security
        </span>
        <span className="flex items-center gap-2 text-ink-2">
          <span className="w-4 border-t-2 border-dotted border-ink-2" aria-hidden="true" />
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
        <b className={`inline-block w-7 ${toneOf(now.score)}`}>{now.grade}</b> {now.score}
        {difference !== 0 && <span className={`ml-1.5 text-xs font-medium ${difference > 0 ? 'text-good' : 'text-critical'}`}>{difference > 0 ? `+${difference}` : `−${-difference}`}</span>}
      </span>
    );
  };
  return (
    <article className="panel overflow-hidden">
      <div className="flex items-center gap-5 px-5 py-4">
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-[15px] font-semibold">{target.name}</h2>
          <p className="truncate text-xs text-ink-2" title={target.path}>
            {target.path}
          </p>
        </div>
        {entries.length > 1 && <Trend entries={entries} />}
        <button type="button" className="button" onClick={() => onOpen(target)}>
          Scan again
        </button>
      </div>
      <table className="w-full table-fixed text-left">
        <thead className="text-xs text-ink-2">
          <tr className="border-t border-line [&>*]:px-5 [&>*]:py-2 [&>*]:font-medium">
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
            <tr key={entry.id} className="border-t border-line [&>*]:px-5 [&>*]:py-2.5">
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
                <button type="button" className="rounded p-1 text-ink-3 hover:bg-sunken hover:text-ink" aria-label={`Delete the scan of ${when(entry.scannedAt)}`} onClick={() => void onRemove(entry.id)}>
                  <Trash2 className="size-4" aria-hidden="true" />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {entries.length > VISIBLE && !showAll && (
        <button type="button" className="link px-5 py-3" onClick={() => setShowAll(true)}>
          Show {entries.length - VISIBLE} more
        </button>
      )}
    </article>
  );
}
