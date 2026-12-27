import { FileCode, FileJson, FileText, LayoutDashboard, RotateCw, Search } from 'lucide-react';
import { type ReactNode, useMemo, useState } from 'react';
import type { Algorithm, ExportFormat, Finding, HistoryEntry, Library, ScanView as Result, Target } from '../../shared/api.js';
import type { JobControl } from '../bridge.js';
import { AREA_LABEL, countBySeverity, type Filter, list, matches, NO_FILTER, plural, seconds, SEVERITIES, SEVERITY_LABEL, when } from '../format.js';
import { ActionButton, DeadlineBar, Failure, FindingRow, Grades, Header, Mark, Notes, Paged, PickButtons, Running, toneOf } from '../parts.js';

interface Props {
  job: JobControl<Result>;
  history: readonly HistoryEntry[];
  isDragging: boolean;
  dropError: string | null;
  onOpen: (target: Target) => void;
}

export function ScanView({ job, history, isDragging, dropError, onOpen }: Props): ReactNode {
  const { state } = job;
  if (state.status === 'running') return <Running label={state.label} progress={state.progress} onCancel={job.cancel} />;
  if (state.status === 'done') return <Results result={state.value} onOpen={onOpen} />;

  const recent = [...new Map([...history].reverse().map((entry) => [entry.target.path, entry])).values()].reverse().slice(0, 4);
  const error = dropError ?? (state.status === 'failed' ? state.message : null);
  return (
    <div className="flex h-full flex-col">
      <Header title="Scan a project" />
      <div className="flex min-h-0 flex-1 flex-col gap-6 overflow-y-auto p-6">
        {error && <Failure message={error} />}
        <div className={`flex min-h-64 flex-1 flex-col items-center justify-center gap-5 rounded-xl border-2 border-dashed px-6 text-center ${isDragging ? 'border-accent bg-accent/10' : 'border-line'}`}>
          <div>
            <h2 className="text-xl font-semibold">{isDragging ? 'Let go to scan it' : 'Drop a project folder or a .zip here'}</h2>
            <p className="mt-1 max-w-[56ch] text-dim">QrypSol looks for leaked secrets, unsafe code and cryptography that a quantum computer will break. Everything stays on this computer.</p>
          </div>
          <div className="flex gap-2">
            <PickButtons onPick={onOpen} />
          </div>
        </div>
        {recent.length > 0 && (
          <section aria-label="Scanned before">
            <h2 className="mb-2 font-semibold">Scanned before</h2>
            <ul className="panel divide-y divide-line">
              {recent.map((entry) => (
                <li key={entry.id}>
                  <button type="button" className="grid w-full grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-6 px-4 py-2.5 text-left hover:bg-raised" onClick={() => onOpen(entry.target)}>
                    <span className="min-w-0">
                      <span className="block truncate font-medium">{entry.target.name}</span>
                      <span className="block truncate text-xs text-dim">{entry.target.path}</span>
                    </span>
                    <span className="text-dim">
                      Security <b className={toneOf(entry.scores.security.score)}>{entry.scores.security.grade}</b>
                      <span className="ml-3">Quantum </span>
                      <b className={toneOf(entry.scores.quantum.score)}>{entry.scores.quantum.grade}</b>
                    </span>
                    <span className="w-32 text-right text-xs text-dim">{when(entry.scannedAt)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </div>
  );
}

const REPORTS: { format: ExportFormat; label: string; file: string; icon: ReactNode }[] = [
  { format: 'plan', label: 'Fix plan', file: 'CLAUDE_SECURITY_FIX.md', icon: <FileText aria-hidden="true" /> },
  { format: 'cbom', label: 'CBOM', file: 'qrypsol-cbom.json', icon: <FileJson aria-hidden="true" /> },
  { format: 'sarif', label: 'SARIF', file: 'qrypsol.sarif', icon: <FileCode aria-hidden="true" /> },
  { format: 'html', label: 'HTML report', file: 'qrypsol-report.html', icon: <LayoutDashboard aria-hidden="true" /> },
];

type Tab = 'findings' | 'algorithms' | 'packages';

function Results({ result, onOpen }: { result: Result; onOpen: (target: Target) => void }): ReactNode {
  const [tab, setTab] = useState<Tab>('findings');
  const [message, setMessage] = useState<string | null>(null);
  const { target, findings, algorithms, libraries } = result;

  const save = async (format: ExportFormat): Promise<void> => {
    const outcome = await window.qrypsol.exportReport(format);
    if (outcome.status === 'failed') setMessage(outcome.message);
    else if (outcome.status === 'done' && outcome.value !== null) setMessage(`Saved ${outcome.value}`);
  };
  const tabs: [Tab, string][] = [
    ['findings', `Findings (${findings.length})`],
    ['algorithms', `Cryptography (${algorithms.length})`],
    ['packages', `Crypto packages (${libraries.length})`],
  ];

  return (
    <div className="flex h-full flex-col">
      <Header title={target.name} detail={`${plural(result.files, 'file')} in ${seconds(result.durationMs)}. ${when(result.scannedAt)}`}>
        <button type="button" className="button" onClick={() => onOpen(target)}>
          <RotateCw aria-hidden="true" />
          Scan again
        </button>
        <PickButtons onPick={onOpen} primary={false} />
      </Header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="space-y-5 p-6 pb-4">
          <div className="flex flex-wrap items-center gap-x-10 gap-y-6">
            <Grades scores={result.scores} />
            <DeadlineBar count={algorithms.filter(({ hasDeadline }) => hasDeadline).length} />
          </div>
          <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Export">
            <ActionButton className="primary" onAction={() => window.qrypsol.copyPlan('claude')}>
              Copy Claude fix prompt
            </ActionButton>
            <ActionButton onAction={() => window.qrypsol.copyPlan('cursor')}>Copy Cursor fix prompt</ActionButton>
            <span className="ml-3 text-dim">Save as</span>
            {REPORTS.map(({ format, label, file, icon }) => (
              <button key={format} type="button" className="button" title={file} onClick={() => void save(format)}>
                {icon}
                {label}
              </button>
            ))}
          </div>
          {message && (
            <p role="status" className="text text-dim">
              {message}
            </p>
          )}
          <Notes notes={result.notes} />
        </div>
        <div role="tablist" aria-label="Results" className="sticky top-0 z-20 flex gap-1 border-b border-line bg-page px-6">
          {tabs.map(([id, label]) => (
            <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => setTab(id)} className={`-mb-px border-b-2 px-3 py-2.5 font-medium ${tab === id ? 'border-accent text-ink' : 'border-transparent text-dim hover:text-ink'}`}>
              {label}
            </button>
          ))}
        </div>
        <div className="p-6 pt-4">
          {tab === 'findings' && <Findings findings={findings} />}
          {tab === 'algorithms' && <Algorithms algorithms={algorithms} />}
          {tab === 'packages' && <Packages libraries={libraries} />}
        </div>
      </div>
    </div>
  );
}

const AREAS: (Finding['category'] | null)[] = [null, 'security', 'quantum'];

function Findings({ findings }: { findings: readonly Finding[] }): ReactNode {
  const [filter, setFilter] = useState<Filter>(NO_FILTER);
  const shown = useMemo(() => findings.filter((finding) => matches(finding, filter)), [findings, filter]);
  // The numbers on the buttons follow the other filters.
  const counts = useMemo(() => countBySeverity(findings.filter((finding) => matches(finding, { ...filter, severity: null }))), [findings, filter]);
  if (findings.length === 0) return <p className="text-dim">No problems found.</p>;
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <label className="relative">
          <span className="sr-only">Search findings</span>
          <Search className="absolute top-2 left-2.5 size-4 text-faint" aria-hidden="true" />
          <input type="search" className="field w-64 pl-8" placeholder="Search by file, rule or text" value={filter.text} onChange={(event) => setFilter({ ...filter, text: event.target.value })} />
        </label>
        <div className="flex gap-1" role="group" aria-label="Severity">
          {SEVERITIES.map((severity) => (
            <button
              key={severity}
              type="button"
              aria-pressed={filter.severity === severity}
              onClick={() => setFilter({ ...filter, severity: filter.severity === severity ? null : severity })}
              className={`button ${filter.severity === severity ? 'border-accent bg-raised' : ''}`}
            >
              <Mark severity={severity} />
              {SEVERITY_LABEL[severity]} {counts[severity]}
            </button>
          ))}
        </div>
        <label>
          <span className="sr-only">Area</span>
          <select className="button pr-2" value={filter.area ?? ''} onChange={(event) => setFilter({ ...filter, area: (event.target.value || null) as Filter['area'] })}>
            {AREAS.map((area) => (
              <option key={area ?? 'all'} value={area ?? ''}>
                {area ? AREA_LABEL[area] : 'All areas'}
              </option>
            ))}
          </select>
        </label>
        <span className="ml-auto text-dim" role="status">
          {shown.length === findings.length ? '' : `${shown.length} of ${findings.length}`}
        </span>
      </div>
      {shown.length === 0 ? (
        <p className="text-dim">
          Nothing matches.{' '}
          <button type="button" className="text-accent hover:underline" onClick={() => setFilter(NO_FILTER)}>
            Show all findings
          </button>
        </p>
      ) : (
        <div className="panel overflow-hidden">
          <Paged items={shown} reset={filter} render={(finding) => <FindingRow key={finding.id} job="scan" finding={finding} />} />
        </div>
      )}
    </>
  );
}

const STATUS: Record<Algorithm['status'], [label: string, className: string]> = {
  vulnerable: ['Quantum-vulnerable', 'text-critical'],
  weak: ['Weak today', 'text-medium'],
  'quantum-safe': ['Quantum-safe', 'text-good'],
};

export function Places({ places }: { places: readonly { file: string; line: number }[] }): ReactNode {
  const [showAll, setShowAll] = useState(false);
  const rest = places.length - 3;
  return (
    <span className="text font-mono text-xs text-dim">
      {(showAll ? places : places.slice(0, 3)).map(({ file, line }) => (
        <span key={`${file}:${line}`} className="block truncate" title={`${file}:${line}`}>
          {file}:{line}
        </span>
      ))}
      {rest > 0 && !showAll && (
        <button type="button" className="font-sans text-accent hover:underline" onClick={() => setShowAll(true)}>
          {rest} more
        </button>
      )}
    </span>
  );
}

const cell = 'px-4 py-2.5 align-top';

function Algorithms({ algorithms }: { algorithms: readonly Algorithm[] }): ReactNode {
  if (algorithms.length === 0) return <p className="text-dim">No cryptography found. The CBOM will be empty.</p>;
  return (
    <>
      <p className="mb-3 text-dim">Everything that goes into the CBOM, an inventory in CycloneDX 1.6 format.</p>
      <table className="panel w-full table-fixed border-separate border-spacing-0 text-left">
        <thead className="text-dim">
          <tr>
            <th scope="col" className={`${cell} w-1/5 font-medium`}>Algorithm</th>
            <th scope="col" className={`${cell} w-1/5 font-medium`}>Status</th>
            <th scope="col" className={`${cell} w-1/4 font-medium`}>Used for</th>
            <th scope="col" className={`${cell} font-medium`}>Where</th>
          </tr>
        </thead>
        <tbody>
          {algorithms.map(({ name, status, usages, places }) => (
            <tr key={`${name} ${status}`} className="[&>*]:border-t [&>*]:border-line">
              <th scope="row" className={`${cell} text font-semibold`}>{name}</th>
              <td className={`${cell} ${STATUS[status][1]}`}>{STATUS[status][0]}</td>
              <td className={`${cell} text-dim`}>{list(usages)}</td>
              <td className={cell}>
                <Places places={places} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export function Packages({ libraries }: { libraries: readonly Library[] }): ReactNode {
  if (libraries.length === 0) return <p className="text-dim">No cryptographic packages found in the dependency files.</p>;
  return (
    <table className="panel w-full table-fixed border-separate border-spacing-0 text-left">
      <thead className="text-dim">
        <tr>
          <th scope="col" className={`${cell} w-1/3 font-medium`}>Package</th>
          <th scope="col" className={`${cell} w-1/4 font-medium`}>Status</th>
          <th scope="col" className={`${cell} font-medium`}>Where</th>
        </tr>
      </thead>
      <tbody>
        {libraries.map(({ label, status, isFine, places }) => (
          <tr key={`${label} ${places[0]?.file}`} className="[&>*]:border-t [&>*]:border-line">
            <th scope="row" className={`${cell} text truncate font-semibold`}>{label}</th>
            <td className={`${cell} ${isFine ? 'text-dim' : 'text-medium'}`}>{status}</td>
            <td className={cell}>
              <Places places={places} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
