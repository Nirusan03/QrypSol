import { ChevronRight, FolderSearch } from 'lucide-react';
import type { ReactNode } from 'react';
import type { HistoryEntry, Target } from '../../shared/api.js';
import { when } from '../format.js';
import { Failure, Header, PickButtons, Spot, toneOf } from '../parts.js';

interface Props {
  history: readonly HistoryEntry[];
  isDragging: boolean;
  error: string | null;
  onOpen: (target: Target) => void;
  onSample: () => void;
}

/** The latest scan of each project, newest first. */
const projectsIn = (history: readonly HistoryEntry[]): HistoryEntry[] => [...new Map([...history].reverse().map((entry) => [entry.target.path, entry])).values()].reverse();

export function HomeView({ history, isDragging, error, onOpen, onSample }: Props): ReactNode {
  const recent = projectsIn(history).slice(0, 6);
  return (
    <div className="flex h-full flex-col">
      <Header title="Open a project" detail="A folder with code, or a .zip file. Everything stays on this computer." />
      <div className="flex min-h-0 flex-1 flex-col gap-7 overflow-y-auto p-7">
        {error && <Failure message={error} />}
        <Spot name="open" className="flex min-h-72 flex-1 flex-col">
          <div className={`flex flex-1 flex-col items-center justify-center gap-6 rounded-xl border-2 border-dashed px-6 text-center transition-colors ${isDragging ? 'border-brand bg-brand-soft' : 'border-edge/50 bg-surface'}`}>
            <FolderSearch className="size-10 text-brand" strokeWidth={1.5} aria-hidden="true" />
            <div>
              <h2 className="text-xl font-bold tracking-[-0.012em]">{isDragging ? 'Let go to scan it' : 'Drop a project folder here'}</h2>
              <p className="mt-1.5 max-w-[58ch] text-ink-2">QrypSol looks for leaked keys, unsafe code and cryptography that a quantum computer will break. It changes nothing in your project.</p>
            </div>
            <div className="flex gap-2">
              <PickButtons onPick={onOpen} />
            </div>
          </div>
        </Spot>
        {recent.length > 0 ? (
          <section aria-labelledby="recent">
            <h2 id="recent" className="mb-2 text-[15px] font-semibold">
              Scanned before
            </h2>
            <ul className="panel divide-y divide-line overflow-hidden">
              {recent.map(({ id, target, scores, scannedAt }) => (
                <li key={id}>
                  <button type="button" className="grid w-full grid-cols-[minmax(0,1fr)_auto_auto_16px] items-center gap-6 px-5 py-3 text-left hover:bg-sunken focus-visible:-outline-offset-2" onClick={() => onOpen(target)}>
                    <span className="min-w-0">
                      <span className="block truncate font-semibold">{target.name}</span>
                      <span className="block truncate text-xs text-ink-2">{target.path}</span>
                    </span>
                    <span className="text-ink-2">
                      Security <b className={`inline-block w-7 ${toneOf(scores.security.score)}`}>{scores.security.grade}</b> Quantum <b className={`inline-block w-7 ${toneOf(scores.quantum.score)}`}>{scores.quantum.grade}</b>
                    </span>
                    <span className="w-32 text-right text-xs text-ink-2">{when(scannedAt)}</span>
                    <ChevronRight className="size-4 text-ink-3" aria-hidden="true" />
                  </button>
                </li>
              ))}
            </ul>
          </section>
        ) : (
          <p className="text-center text-ink-2">
            No project at hand?{' '}
            <button type="button" className="link" onClick={onSample}>
              Look around with the example project
            </button>
          </p>
        )}
      </div>
    </div>
  );
}
