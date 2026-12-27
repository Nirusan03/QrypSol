import { Check, ChevronRight, Copy, FileArchive, FolderOpen, TriangleAlert, X } from 'lucide-react';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import type { Finding, Job, Progress, Scores, Severity, Target } from '../shared/api.js';
import { SEVERITY_LABEL } from './format.js';

/** Each level has its own shape, so severity never depends on colour alone. */
const SHAPE: Record<Severity, string> = {
  CRITICAL: 'M4 0h6l4 4v6l-4 4H4l-4-4V4z',
  HIGH: 'M7 1l7 12H0z',
  MEDIUM: 'M7 0l7 7-7 7-7-7z',
  LOW: 'M7 1.5a5.5 5.5 0 1 0 0 11a5.5 5.5 0 1 0 0-11zm0 3a2.5 2.5 0 1 1 0 5a2.5 2.5 0 1 1 0-5z',
};
const FILL: Record<Severity, string> = { CRITICAL: 'fill-critical', HIGH: 'fill-high', MEDIUM: 'fill-medium', LOW: 'fill-low' };

export const Mark = ({ severity }: { severity: Severity }): ReactNode => (
  <svg viewBox="0 0 14 14" className={`size-3 shrink-0 ${FILL[severity]}`} aria-hidden="true">
    <path d={SHAPE[severity]} />
  </svg>
);

export const SeverityTag = ({ severity }: { severity: Severity }): ReactNode => (
  <span className="inline-flex items-center gap-2 text-dim">
    <Mark severity={severity} />
    {SEVERITY_LABEL[severity]}
  </span>
);

const RADIUS = 72;
const SWEEP = 0.75 * 2 * Math.PI * RADIUS;
export const toneOf = (score: number): string => (score >= 80 ? 'text-good' : score >= 60 ? 'text-medium' : 'text-critical');

export function Gauge({ label, score, grade }: { label: string; score: number; grade: string }): ReactNode {
  const arc = (length: number, className: string): ReactNode => (
    <circle className={className} cx="90" cy="90" r={RADIUS} fill="none" stroke="currentColor" strokeWidth="12" strokeLinecap="round" strokeDasharray={`${length.toFixed(1)} 1000`} transform="rotate(135 90 90)" />
  );
  return (
    <figure className="w-36 text-center">
      <svg viewBox="0 0 180 160" role="img" aria-label={`${label}: grade ${grade}, ${score} out of 100`} className={`block w-full ${toneOf(score)}`}>
        {arc(SWEEP, 'opacity-20')}
        {score > 0 && arc((SWEEP * score) / 100, 'arc')}
        <text x="90" y="100" textAnchor="middle" className="fill-ink text-[46px] font-bold">
          {grade}
        </text>
        <text x="90" y="128" textAnchor="middle" className="fill-dim text-[16px]">
          {score} of 100
        </text>
      </svg>
      <figcaption className="font-semibold">{label}</figcaption>
    </figure>
  );
}

export const Grades = ({ scores }: { scores: Scores }): ReactNode => (
  <div className="flex gap-6">
    <Gauge label="Security hygiene" {...scores.security} />
    <Gauge label="Quantum readiness" {...scores.quantum} />
  </div>
);

const START = 2026;
const END = 2039;
const PHASES = [
  { until: 2031, label: 'Allowed', detail: 'until the end of 2030', className: 'bg-[#93a5c2]' },
  { until: 2036, label: 'Deprecated', detail: '2031 to 2035', className: 'bg-medium' },
  { until: END, label: 'Disallowed', detail: 'from 2036', className: 'bg-critical' },
];

/** Where today stands on the schedule of NIST IR 8547. */
export function DeadlineBar({ count, now = new Date() }: { count: number; now?: Date }): ReactNode {
  const today = Math.min(1, Math.max(0, (now.getFullYear() + now.getMonth() / 12 - START) / (END - START)));
  return (
    <section aria-label="NIST deadlines" className="min-w-0 flex-1">
      <h2 className="text-base font-semibold">{count === 0 ? 'No quantum-vulnerable algorithms found' : `${count} ${count === 1 ? 'algorithm has' : 'algorithms have'} an end date`}</h2>
      <p className="mt-1 max-w-[62ch] text-dim">
        NIST retires RSA, elliptic-curve and Diffie-Hellman cryptography on this schedule, at every key size.{' '}
        {count > 0 && 'Move key exchange first, because traffic recorded today can be decrypted later. '}
        <button type="button" className="text-accent hover:underline" onClick={() => void window.qrypsol.openLink('nist')}>
          Read NIST IR 8547
        </button>
      </p>
      <div className="relative mt-3 pt-5.5">
        <div className="absolute top-0 h-5 border-l-2 border-ink pl-2 text-xs leading-4 font-medium" style={{ left: `${(today * 100).toFixed(1)}%` }}>
          Today
        </div>
        <div className="flex gap-0.5 overflow-hidden rounded-md">
          {PHASES.map(({ until, label, detail, className }, index) => (
            <div key={label} className={`min-w-0 px-3 py-1.5 text-on-accent ${className}`} style={{ flex: until - (PHASES[index - 1]?.until ?? START) }}>
              <div className="truncate font-semibold">{label}</div>
              <div className="truncate text-xs">{detail}</div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

/** Says for a moment that something was copied or saved. */
export function ActionButton({ onAction, children, done = 'Copied', className = 'button', icon }: { onAction: () => Promise<boolean>; children: string; done?: string; className?: string; icon?: ReactNode }): ReactNode {
  const [state, setState] = useState<'ready' | 'done' | 'failed'>('ready');
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const act = async (): Promise<void> => {
    setState((await onAction().catch(() => false)) ? 'done' : 'failed');
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState('ready'), 1800);
  };
  return (
    <button type="button" className={className} onClick={() => void act()} aria-live="polite">
      {state === 'done' ? <Check aria-hidden="true" /> : (icon ?? <Copy aria-hidden="true" />)}
      {state === 'done' ? done : state === 'failed' ? 'Did not work. Run the check again' : children}
    </button>
  );
}

export function Snippet({ finding: { snippet } }: { finding: Finding }): ReactNode {
  return (
    <pre className="code" tabIndex={0} aria-label={`Code around line ${snippet.highlight}`}>
      {snippet.lines.map((text, index) => {
        const number = snippet.startLine + index;
        const isHit = number === snippet.highlight;
        return (
          <div key={number} className={`flex min-w-max pr-4 ${isHit ? 'bg-critical/15 shadow-[inset_3px_0_var(--color-critical)]' : ''}`}>
            <span className={`w-12 shrink-0 pr-4 text-right select-none ${isHit ? 'text-ink' : 'text-faint'}`}>{number}</span>
            <span className="whitespace-pre">{text || ' '}</span>
          </div>
        );
      })}
    </pre>
  );
}

/** The reason, the target, the steps and the prompt of one finding. */
export function Advice({ job, finding }: { job: Job; finding: Finding }): ReactNode {
  return (
    <div className="space-y-3">
      <Snippet finding={finding} />
      <p className="text max-w-[80ch] text-dim">{finding.why}</p>
      {finding.replacement && (
        <p className="text max-w-[80ch]">
          <span className="font-semibold">Move to: </span>
          {finding.replacement}
        </p>
      )}
      <ol className="text max-w-[80ch] list-decimal space-y-1 pl-5 text-dim">
        {finding.fix.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      {finding.example && <pre className="code px-4">{finding.example}</pre>}
      <ActionButton onAction={() => window.qrypsol.copyPrompt(job, finding.id)}>Copy Claude/Cursor fix prompt</ActionButton>
    </div>
  );
}

const PAGE_SIZE = 100;

/** Shows long lists in steps, so that thousands of findings do not slow the window down. */
export function Paged<T>({ items, render, reset }: { items: readonly T[]; render: (item: T) => ReactNode; reset: unknown }): ReactNode {
  const [count, setCount] = useState(PAGE_SIZE);
  useEffect(() => setCount(PAGE_SIZE), [reset]);
  const rest = items.length - count;
  return (
    <>
      {items.slice(0, count).map(render)}
      {rest > 0 && (
        <button type="button" className="button m-3" onClick={() => setCount(count + PAGE_SIZE)}>
          Show {Math.min(rest, PAGE_SIZE)} more of {rest.toLocaleString('en')}
        </button>
      )}
    </>
  );
}

export function FindingRow({ job, finding, showFile = true }: { job: Job; finding: Finding; showFile?: boolean }): ReactNode {
  const [isOpen, setOpen] = useState(false);
  return (
    <div className="border-b border-line last:border-b-0">
      <button type="button" aria-expanded={isOpen} onClick={() => setOpen(!isOpen)} className="grid w-full grid-cols-[16px_88px_minmax(0,1fr)_minmax(0,auto)] items-center gap-3 px-3 py-2 text-left hover:bg-raised">
        <ChevronRight className={`size-4 text-faint transition-transform ${isOpen ? 'rotate-90' : ''}`} aria-hidden="true" />
        <SeverityTag severity={finding.severity} />
        <span className="truncate">
          <span className="font-medium">{finding.title}</span>
          {finding.subject && <span className="ml-2 font-mono text-xs text-dim">{finding.subject}</span>}
        </span>
        <span className="truncate font-mono text-xs text-dim" title={`${finding.file}:${finding.line}`}>
          {showFile ? `${finding.file}:${finding.line}` : `line ${finding.line}`}
        </span>
      </button>
      {isOpen && (
        <div className="px-3 pt-1 pb-4 pl-[43px]">
          <Advice job={job} finding={finding} />
        </div>
      )}
    </div>
  );
}

export const Notes = ({ notes }: { notes: readonly string[] }): ReactNode =>
  notes.length > 0 && (
    <ul className="text space-y-1 text-dim">
      {notes.map((note) => (
        <li key={note} className="flex gap-2">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-medium" aria-hidden="true" />
          {note}
        </li>
      ))}
    </ul>
  );

export const Failure = ({ message }: { message: string }): ReactNode => (
  <p role="alert" className="text flex max-w-[80ch] gap-2 rounded-lg border border-critical/50 bg-critical/10 px-4 py-3">
    <TriangleAlert className="mt-0.5 size-4 shrink-0 text-critical" aria-hidden="true" />
    {message}
  </p>
);

export function Running({ label, progress, onCancel }: { label: string; progress: Progress | undefined; onCancel: () => void }): ReactNode {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-4 text-center" role="status">
      <h2 className="text-lg font-semibold">{label}</h2>
      <div className="h-1.5 w-80 overflow-hidden rounded-full bg-raised">
        <div className="slide h-full w-1/4 rounded-full bg-accent" />
      </div>
      <p className="h-10 max-w-[60ch] text-dim">
        {progress ? (
          <>
            {progress.files.toLocaleString('en')} {progress.files === 1 ? 'file' : 'files'} read
            <span className="block truncate font-mono text-xs">{progress.file}</span>
          </>
        ) : (
          'Starting'
        )}
      </p>
      <button type="button" className="button" onClick={onCancel}>
        <X aria-hidden="true" />
        Cancel
      </button>
    </div>
  );
}

/** Title and actions of a view. Moves the window on macOS. */
export const Header = ({ title, detail, children }: { title: string; detail?: ReactNode; children?: ReactNode }): ReactNode => (
  <header className="drag flex h-18 shrink-0 items-center gap-4 border-b border-line px-6">
    <div className="min-w-0 flex-1">
      <h1 className="truncate text-lg leading-6 font-semibold">{title}</h1>
      {detail && <p className="truncate text-dim">{detail}</p>}
    </div>
    <div className="flex shrink-0 gap-2 [-webkit-app-region:no-drag]">{children}</div>
  </header>
);

export function PickButtons({ onPick, primary = true }: { onPick: (target: Target) => void; primary?: boolean }): ReactNode {
  const pick = (choose: () => Promise<Target | null>) => async (): Promise<void> => {
    const target = await choose();
    if (target) onPick(target);
  };
  return (
    <>
      <button type="button" className={primary ? 'primary' : 'button'} onClick={() => void pick(() => window.qrypsol.chooseFolder())()}>
        <FolderOpen aria-hidden="true" />
        Select folder
      </button>
      <button type="button" className="button" onClick={() => void pick(() => window.qrypsol.chooseZip())()}>
        <FileArchive aria-hidden="true" />
        Select zip
      </button>
    </>
  );
}
