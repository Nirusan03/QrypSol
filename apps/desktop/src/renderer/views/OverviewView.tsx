import { ChevronDown, ChevronRight, RotateCw } from 'lucide-react';
import { type ReactNode, useMemo, useRef, useState } from 'react';
import { URGENCY } from '../../../../../src/explain/index.js';
import { startHere, verdict } from '../../../../../src/reporters/overview.js';
import { problemsIn } from '../../../../../src/reporters/problems.js';
import type { ExportFormat, ScanView as Result } from '../../shared/api.js';
import { plural, seconds, when } from '../format.js';
import { ActionButton, Grades, Header, Mark, Notes, Schedule, Spot } from '../parts.js';

interface Props {
  result: Result;
  /** What the other checks of the project have found, once they are done. */
  others: readonly { id: 'infrastructure' | 'packages'; label: string; text: string }[];
  onScan: () => void;
  onShow: (findingId: string) => void;
  onView: (view: 'findings' | 'cryptography' | 'infrastructure' | 'packages') => void;
}

const REPORTS: { format: ExportFormat; label: string; about: string }[] = [
  { format: 'html', label: 'Report', about: 'One file for the browser, to read or to send' },
  { format: 'plan', label: 'Fix plan', about: 'For an AI agent such as Claude or Cursor' },
  { format: 'cbom', label: 'CBOM', about: 'The list of all cryptography, for other tools' },
  { format: 'sarif', label: 'SARIF', about: 'For code scanning, for example on GitHub' },
];

function SaveMenu({ onSaved }: { onSaved: (message: string) => void }): ReactNode {
  const box = useRef<HTMLDetailsElement>(null);
  const save = async (format: ExportFormat): Promise<void> => {
    if (box.current) box.current.open = false;
    const outcome = await window.qrypsol.exportReport(format);
    if (outcome.status === 'failed') onSaved(outcome.message);
    else if (outcome.status === 'done' && outcome.value !== null) onSaved(`Saved ${outcome.value}`);
  };
  const copyForCursor = async (): Promise<void> => {
    if (box.current) box.current.open = false;
    onSaved((await window.qrypsol.copyPlan('cursor')) ? 'Copied the fix plan for Cursor' : 'Scan the project again first.');
  };
  return (
    <details
      ref={box}
      className="relative"
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false;
      }}
      onKeyDown={(event) => {
        if (event.key === 'Escape') event.currentTarget.open = false;
      }}
    >
      <summary className="button list-none">
        Export
        <ChevronDown aria-hidden="true" />
      </summary>
      <div className="absolute right-0 z-30 mt-1.5 w-80 rounded-xl border border-line bg-surface p-1.5 shadow-[0_16px_40px_-12px_rgb(4_14_46/0.35)]">
        {REPORTS.map(({ format, label, about }) => (
          <button key={format} type="button" className="block w-full rounded-lg px-3 py-2 text-left hover:bg-sunken" onClick={() => void save(format)}>
            <span className="block font-semibold">{label}</span>
            <span className="block text-ink-2">{about}</span>
          </button>
        ))}
        <button type="button" className="mt-1 block w-full rounded-lg border-t border-line px-3 py-2 text-left hover:bg-sunken" onClick={() => void copyForCursor()}>
          <span className="block font-semibold">Copy fix plan for Cursor</span>
          <span className="block text-ink-2">The same plan, worded for the Cursor agent</span>
        </button>
      </div>
    </details>
  );
}

export function OverviewView({ result, others, onScan, onShow, onView }: Props): ReactNode {
  const [message, setMessage] = useState<string | null>(null);
  const { target, findings, algorithms, scores } = result;
  const subjects = useMemo(() => {
    const problems = problemsIn(findings);
    return startHere(problems).map((subject) => ({ ...subject, finding: problems.find(({ finding }) => subject.topic.rules.some((rule) => rule === finding.ruleId))?.finding }));
  }, [findings]);
  const rows: { view: Parameters<Props['onView']>[0]; label: string; text: string }[] = [
    { view: 'findings', label: 'Findings', text: findings.length === 0 ? 'Nothing found' : plural(findings.length, 'problem') },
    { view: 'cryptography', label: 'Cryptography', text: `${plural(algorithms.length, 'algorithm')}, ${algorithms.filter(({ status }) => status === 'vulnerable').length} quantum-vulnerable` },
    ...others.map(({ id, label, text }) => ({ view: id, label, text })),
  ];
  return (
    <div className="flex h-full flex-col">
      <Header title={target.name} detail={`${target.isSample ? 'Example project. ' : ''}${plural(result.files, 'file')} in ${seconds(result.durationMs)}. ${when(result.scannedAt)}`}>
        <button type="button" className="button" onClick={onScan}>
          <RotateCw aria-hidden="true" />
          Scan again
        </button>
        <SaveMenu onSaved={setMessage} />
        {findings.length > 0 && (
          <ActionButton className="primary" onAction={() => window.qrypsol.copyPlan('claude')}>
            Copy fix plan
          </ActionButton>
        )}
      </Header>
      <div className="min-h-0 flex-1 space-y-8 overflow-y-auto p-7">
        <div>
          <p className="text max-w-[80ch] text-[17px] leading-snug font-semibold">{verdict(findings)}</p>
          {message && (
            <p role="status" className="text mt-2 text-ink-2">
              {message}
            </p>
          )}
        </div>
        <div className="panel grid grid-cols-2 divide-x divide-line">
          <Spot name="grades" className="p-7">
            <Grades scores={scores} />
          </Spot>
          <Spot name="schedule" className="flex flex-col justify-center p-7">
            <Schedule count={algorithms.filter(({ hasDeadline }) => hasDeadline).length} />
          </Spot>
        </div>
        {subjects.length > 0 && (
          <Spot name="start">
            <section aria-labelledby="start-here">
              <h2 id="start-here" className="mb-2 text-[17px] font-bold tracking-[-0.008em]">
                Start here
              </h2>
              <ol className="divide-y divide-line border-y border-line">
                {subjects.map(({ topic, severity, places, finding }, index) => (
                  <li key={topic.id} className="grid grid-cols-[28px_minmax(0,1fr)_auto] items-start gap-x-3 py-4">
                    <span className="text-xl leading-6 font-bold text-brand">{index + 1}</span>
                    <div>
                      <h3 className="text-[15px] font-semibold">{topic.title}</h3>
                      <p className="mt-0.5 max-w-[80ch] text-ink-2">{topic.what}</p>
                      <p className="mt-1.5 flex items-center gap-2">
                        <Mark severity={severity} />
                        <span className="font-medium">{URGENCY[topic.urgency]}</span>
                        <span className="truncate font-mono text-xs text-ink-2">{places[0]}</span>
                        {places.length > 1 && <span className="shrink-0 text-ink-2">and {plural(places.length - 1, 'other place')}</span>}
                      </p>
                    </div>
                    {finding && (
                      <button type="button" className="button" aria-label={`Show how to fix it: ${topic.title}`} onClick={() => onShow(finding.id)}>
                        Show how to fix it
                      </button>
                    )}
                  </li>
                ))}
              </ol>
            </section>
          </Spot>
        )}
        <section aria-labelledby="all-checks">
          <h2 id="all-checks" className="mb-2 text-[17px] font-bold tracking-[-0.008em]">
            Everything in this project
          </h2>
          <ul className="panel divide-y divide-line overflow-hidden">
            {rows.map(({ view, label, text }) => (
              <li key={view}>
                <button type="button" onClick={() => onView(view)} className="grid w-full grid-cols-[180px_minmax(0,1fr)_16px] items-center gap-4 px-5 py-3 text-left hover:bg-sunken focus-visible:-outline-offset-2">
                  <span className="font-semibold">{label}</span>
                  <span className="truncate text-ink-2">{text}</span>
                  <ChevronRight className="size-4 text-ink-3" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>
        </section>
        <Notes notes={result.notes} />
      </div>
    </div>
  );
}
