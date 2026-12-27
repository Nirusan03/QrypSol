import { Check, Copy, FileArchive, FolderOpen, TriangleAlert, X } from 'lucide-react';
import { createContext, type ReactNode, useContext, useEffect, useRef, useState } from 'react';
import type { Finding, Progress, Scores, Severity, Target } from '../shared/api.js';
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
  <span className="inline-flex items-center gap-2">
    <Mark severity={severity} />
    {SEVERITY_LABEL[severity]}
  </span>
);

/** The name of the part that the guide talks about right now. */
export const GuideSpot = createContext<string | null>(null);
/** Puts a frame around this part while the guide talks about it. */
export function Spot({ name, className = '', children }: { name: string; className?: string; children: ReactNode }): ReactNode {
  const isLit = useContext(GuideSpot) === name;
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (isLit) box.current?.scrollIntoView({ block: 'nearest' });
  }, [isLit]);
  return (
    <div ref={box} className={`${className} ${isLit ? 'spot' : ''}`}>
      {children}
    </div>
  );
}

export const toneOf = (score: number): string => (score >= 80 ? 'text-good' : score >= 60 ? 'text-medium' : 'text-critical');

const BANDS = [
  ['F', 'flex-[60]'],
  ['D', 'flex-[10]'],
  ['C', 'flex-[10]'],
  ['B', 'flex-[10]'],
  ['A', 'flex-[10]'],
] as const;

/** The grade on a ruler from 0 to 100, with the letters where their ranges are. The report draws the same one. */
function GradeRuler({ label, about, score, grade }: { label: string; about: string; score: number; grade: string }): ReactNode {
  return (
    <div className={toneOf(score)}>
      <div className="flex items-end justify-between gap-4">
        <div className="text-ink">
          <h3 className="text-[15px] font-semibold">{label}</h3>
          <p className="text-ink-2">{about}</p>
        </div>
        <strong className="text-[38px] leading-none font-bold" aria-hidden="true">
          {grade}
        </strong>
      </div>
      <div className="relative mt-3.5" role="img" aria-label={`${label}: grade ${grade}, ${score} out of 100`}>
        <svg className="block h-2 w-full rounded" aria-hidden="true">
          <rect width="100%" height="8" className="fill-line" />
          <rect width={`${score}%`} height="8" rx="4" fill="currentColor" className="grow" />
        </svg>
        <svg className="absolute -top-[5px] left-0 h-[18px] w-full overflow-visible" aria-hidden="true">
          <rect x={`${score}%`} width="4" height="18" rx="2" transform="translate(-2 0)" className="fill-ink stroke-surface [paint-order:stroke]" strokeWidth="4" />
        </svg>
        <div className="mt-2 flex text-xs text-ink-3" aria-hidden="true">
          {BANDS.map(([letter, size]) => (
            <span key={letter} className={`${size} border-l border-line pl-1.5 leading-tight ${grade.startsWith(letter) ? 'font-bold text-ink' : ''}`}>
              {letter}
            </span>
          ))}
        </div>
      </div>
      <p className="mt-1 text-xs text-ink-2 tabular-nums">{score} of 100</p>
    </div>
  );
}

export const Grades = ({ scores }: { scores: Scores }): ReactNode => (
  <div className="grid gap-7">
    <GradeRuler label="Security hygiene" about="What an attacker can use today" {...scores.security} />
    <GradeRuler label="Quantum readiness" about="How well your cryptography will age" {...scores.quantum} />
  </div>
);

const START = 2026;
const END = 2039;
const PHASES = [
  { label: 'Allowed', detail: 'until the end of 2030', size: 'flex-[5]', bar: 'bg-line' },
  { label: 'Deprecated', detail: '2031 to 2035', size: 'flex-[5]', bar: 'bg-medium' },
  { label: 'Disallowed', detail: 'from 2036', size: 'flex-[3]', bar: 'bg-critical' },
];

/** Where today stands on the schedule of NIST IR 8547. */
export function Schedule({ count, now = new Date() }: { count: number; now?: Date }): ReactNode {
  const today = Math.min(1, Math.max(0, (now.getFullYear() + now.getMonth() / 12 - START) / (END - START)));
  return (
    <div>
      <h3 className="text-[15px] font-semibold">{count === 0 ? 'No quantum-vulnerable algorithms found' : `${count} ${count === 1 ? 'algorithm has' : 'algorithms have'} an end date`}</h3>
      <p className="mt-1 max-w-[62ch] text-ink-2">
        NIST retires RSA, elliptic curves and Diffie-Hellman on this schedule, at every key size.{' '}
        {count > 0 && 'Replace key exchange first, because traffic recorded today can be opened later. '}
        <button type="button" className="link" onClick={() => void window.qrypsol.openLink('nist')}>
          Read NIST IR 8547
        </button>
      </p>
      <div className="relative mt-11">
        <svg className="absolute -top-[5px] left-0 h-[18px] w-full overflow-visible" aria-hidden="true">
          <svg x={`${(today * 100).toFixed(1)}%`} className="overflow-visible">
            <rect x="-2" width="4" height="18" rx="2" className="fill-ink stroke-surface [paint-order:stroke]" strokeWidth="4" />
            <text x="-2" y="-8" className="fill-ink text-xs font-semibold">
              Today
            </text>
          </svg>
        </svg>
        <div className="flex gap-[3px]">
          {PHASES.map(({ label, detail, size, bar }) => (
            <div key={label} className={`min-w-0 ${size}`}>
              <div className={`h-2 rounded ${bar}`} />
              <div className="mt-2.5 font-semibold whitespace-nowrap">{label}</div>
              <div className="text-xs text-ink-2">{detail}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/** Says for a moment that something was copied. */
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
          <div key={number} className={`flex min-w-max pr-4 ${isHit ? 'bg-brand-soft shadow-[inset_3px_0_var(--brand)]' : ''}`}>
            <span className={`w-12 shrink-0 pr-4 text-right select-none ${isHit ? 'text-ink' : 'text-ink-3'}`}>{number}</span>
            <span className="whitespace-pre">{text || ' '}</span>
          </div>
        );
      })}
    </pre>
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

export const Notes = ({ notes }: { notes: readonly string[] }): ReactNode =>
  notes.length > 0 && (
    <ul className="text max-w-[90ch] space-y-1 text-ink-2">
      {notes.map((note) => (
        <li key={note} className="flex gap-2">
          <TriangleAlert className="mt-[3px] size-4 shrink-0 text-medium" aria-hidden="true" />
          {note}
        </li>
      ))}
    </ul>
  );

export const Failure = ({ message }: { message: string }): ReactNode => (
  <p role="alert" className="text flex max-w-[80ch] gap-2.5 rounded-lg border border-critical/50 bg-critical/8 px-4 py-3">
    <TriangleAlert className="mt-[3px] size-4 shrink-0 text-critical" aria-hidden="true" />
    {message}
  </p>
);

export function Running({ label, progress, onCancel }: { label: string; progress: Progress | undefined; onCancel: () => void }): ReactNode {
  return (
    <div className="drag flex h-full flex-col items-center justify-center gap-4 text-center" role="status">
      <h2 className="text-lg font-semibold">{label}</h2>
      <div className="h-2 w-80 overflow-hidden rounded bg-line">
        <div className="slide h-full w-1/4 rounded bg-brand" />
      </div>
      <p className="h-10 max-w-[60ch] text-ink-2">
        {progress ? (
          <>
            {progress.files.toLocaleString('en')} {progress.files === 1 ? 'file' : 'files'} read
            <span className="block truncate font-mono text-xs">{progress.file}</span>
          </>
        ) : (
          'Starting'
        )}
      </p>
      <button type="button" className="button [-webkit-app-region:no-drag]" onClick={onCancel}>
        <X aria-hidden="true" />
        Cancel
      </button>
    </div>
  );
}

/** Title and actions of a view. Moves the window on macOS. */
export const Header = ({ title, detail, children }: { title: string; detail?: ReactNode; children?: ReactNode }): ReactNode => (
  <header className="drag flex min-h-[76px] shrink-0 items-center gap-4 border-b border-line bg-surface px-7 py-3">
    <div className="min-w-0 flex-1">
      <h1 className="truncate text-[19px] leading-7 font-bold tracking-[-0.012em]">{title}</h1>
      {detail && <p className="truncate text-ink-2">{detail}</p>}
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
        Open folder
      </button>
      <button type="button" className="button" onClick={() => void pick(() => window.qrypsol.chooseZip())()}>
        <FileArchive aria-hidden="true" />
        Open zip
      </button>
    </>
  );
}

/** For views that have nothing to show yet: what will be here, and how to get it. */
export const Empty = ({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }): ReactNode => (
  <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-5 p-8 text-center">
    <div>
      <h2 className="text-lg font-semibold">{title}</h2>
      <p className="mx-auto mt-1.5 max-w-[56ch] text-ink-2">{children}</p>
    </div>
    {actions && <div className="flex gap-2">{actions}</div>}
  </div>
);
