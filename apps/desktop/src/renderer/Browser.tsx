import { Search } from 'lucide-react';
import { type KeyboardEvent, type ReactNode, useMemo, useRef, useState } from 'react';
import { topicFor } from '../../../../src/explain/index.js';
import type { Finding, Job } from '../shared/api.js';
import { Before, Meaning, Part, Timing } from './Explanation.js';
import { AREA_LABEL, countBySeverity, type Filter, groupBy, matches, NO_FILTER, SEVERITIES, SEVERITY_LABEL } from './format.js';
import { ActionButton, Mark, Paged, SeverityTag, Snippet, Spot } from './parts.js';

interface Props {
  job: Job;
  findings: readonly Finding[];
  /** The finding to start with. Without it, the first one is open. */
  selected?: string | null;
  onSelect: (id: string) => void;
  /** Puts the file name above its findings. */
  byFile?: boolean;
  /** Fixes that are ticked off, by fingerprint. */
  ticked?: ReadonlySet<string>;
  onTick?: (fingerprint: string, isDone: boolean) => void;
}

const AREAS: (Finding['category'] | null)[] = [null, 'security', 'quantum'];

/** A list of findings on the left, and everything about the selected one on the right. */
export function Browser({ job, findings, selected, onSelect, byFile = false, ticked, onTick }: Props): ReactNode {
  const [filter, setFilter] = useState<Filter>(NO_FILTER);
  const shown = useMemo(() => findings.filter((finding) => matches(finding, filter)), [findings, filter]);
  // The numbers on the buttons follow the other filters.
  const counts = useMemo(() => countBySeverity(findings.filter((finding) => matches(finding, { ...filter, severity: null }))), [findings, filter]);
  const current = shown.find(({ id }) => id === selected) ?? shown[0];
  const hasAreas = findings.some(({ category }) => category === 'quantum') && findings.some(({ category }) => category === 'security');

  const list = useRef<HTMLDivElement>(null);
  const move = (event: KeyboardEvent): void => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!step || !current) return;
    event.preventDefault();
    const next = shown[shown.indexOf(current) + step];
    if (!next) return;
    onSelect(next.id);
    list.current?.querySelector<HTMLElement>(`[data-id="${CSS.escape(next.id)}"]`)?.focus();
  };

  const row = (finding: Finding): ReactNode => {
    const isOpen = finding === current;
    const isDone = ticked?.has(finding.fingerprint) ?? false;
    return (
      <button
        key={finding.id}
        type="button"
        role="option"
        aria-selected={isOpen}
        tabIndex={isOpen ? 0 : -1}
        data-id={finding.id}
        onClick={() => onSelect(finding.id)}
        className={`grid w-full grid-cols-[12px_minmax(0,1fr)] gap-x-3 px-4 py-2.5 text-left focus-visible:-outline-offset-2 ${isOpen ? 'bg-brand-soft' : 'hover:bg-sunken'}`}
      >
        <span className="pt-[5px]">
          <Mark severity={finding.severity} />
          <span className="sr-only">{SEVERITY_LABEL[finding.severity]}</span>
        </span>
        <span className="min-w-0">
          <span className={`block truncate font-medium ${isDone ? 'text-ink-3 line-through' : ''}`}>{finding.title}</span>
          <span className="block truncate font-mono text-xs text-ink-2">{byFile ? `line ${finding.line}${finding.subject ? `  ${finding.subject}` : ''}` : `${finding.file}:${finding.line}`}</span>
        </span>
      </button>
    );
  };

  return (
    <div className="flex min-h-0 flex-1">
      <Spot name="list" className="flex w-[clamp(280px,34%,420px)] shrink-0 flex-col border-r border-line bg-surface">
        <div className="space-y-2.5 border-b border-line p-4">
          <label className="relative block">
            <span className="sr-only">Search findings</span>
            <Search className="absolute top-[9px] left-3 size-4 text-ink-3" aria-hidden="true" />
            <input type="search" className="field w-full pl-9" placeholder="File, rule or algorithm" value={filter.text} onChange={(event) => setFilter({ ...filter, text: event.target.value })} />
          </label>
          <div className="flex gap-1.5" role="group" aria-label="Severity">
            {SEVERITIES.map((severity) => (
              <button
                key={severity}
                type="button"
                aria-pressed={filter.severity === severity}
                aria-label={`${SEVERITY_LABEL[severity]} ${counts[severity]}`}
                title={SEVERITY_LABEL[severity]}
                onClick={() => setFilter({ ...filter, severity: filter.severity === severity ? null : severity })}
                className={`flex h-8 flex-1 items-center justify-center gap-2 rounded-lg border font-medium tabular-nums ${filter.severity === severity ? 'border-brand bg-brand-soft' : 'border-line hover:border-edge'}`}
              >
                <Mark severity={severity} />
                {counts[severity]}
              </button>
            ))}
          </div>
          <div className="flex min-h-6 items-center justify-between gap-3 text-ink-2">
            <span role="status">{shown.length === findings.length ? `${findings.length} in total` : `${shown.length} of ${findings.length}`}</span>
            {hasAreas && (
              <label>
                <span className="sr-only">Area</span>
                <select className="rounded-md bg-surface py-0.5 text-right font-medium text-ink" value={filter.area ?? ''} onChange={(event) => setFilter({ ...filter, area: (event.target.value || null) as Filter['area'] })}>
                  {AREAS.map((area) => (
                    <option key={area ?? 'all'} value={area ?? ''}>
                      {area ? AREA_LABEL[area] : 'All areas'}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        </div>
        <div ref={list} role="listbox" aria-label="Findings" onKeyDown={move} className="min-h-0 flex-1 overflow-y-auto">
          {shown.length === 0 ? (
            <p className="p-5 text-ink-2">
              Nothing matches.{' '}
              <button type="button" className="link" onClick={() => setFilter(NO_FILTER)}>
                Show all findings
              </button>
            </p>
          ) : byFile ? (
            groupBy(shown, ({ file }) => file).map(([file, items]) => (
              <div key={file} role="group" aria-label={file} className="border-b border-line pb-1 last:border-b-0">
                <h2 className="truncate px-4 pt-3 pb-1 font-mono text-xs font-semibold" title={file}>
                  {file}
                </h2>
                <Paged items={items} reset={filter} render={row} />
              </div>
            ))
          ) : (
            <div className="divide-y divide-line">
              <Paged items={shown} reset={filter} render={row} />
            </div>
          )}
        </div>
      </Spot>
      {current && <Detail key={current.id} job={job} finding={current} isDone={ticked?.has(current.fingerprint) ?? false} {...(onTick ? { onTick } : {})} />}
    </div>
  );
}

/** Code, meaning, risk, steps and example of one finding, in the order in which a newcomer asks for them. */
function Detail({ job, finding, isDone, onTick }: { job: Job; finding: Finding; isDone: boolean; onTick?: Props['onTick'] }): ReactNode {
  const topic = topicFor(finding.ruleId);
  return (
    <article className="min-w-0 flex-1 overflow-y-auto" aria-label={finding.title}>
      <div className="max-w-[820px] space-y-6 px-8 pt-7 pb-14">
        <header>
          <p className="flex flex-wrap items-center gap-x-4 text-ink-2">
            <SeverityTag severity={finding.severity} />
            <span className="text font-mono text-xs">
              {finding.file}:{finding.line}
            </span>
          </p>
          <h2 className="text mt-1.5 text-[22px] leading-tight font-bold tracking-[-0.015em]">
            {finding.title}
            {finding.subject && <span className="ml-2 font-mono text-[15px] font-normal tracking-normal text-ink-2">{finding.subject}</span>}
          </h2>
          <Spot name="prompt" className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2 self-start">
            <ActionButton className="primary" onAction={() => window.qrypsol.copyPrompt(job, finding.id)}>
              Copy fix prompt
            </ActionButton>
            {onTick ? (
              <label className="flex items-center gap-2 font-medium">
                <input type="checkbox" className="size-4 accent-brand" checked={isDone} onChange={(event) => onTick(finding.fingerprint, event.target.checked)} />
                I have fixed this
              </label>
            ) : (
              <span className="text-ink-2">for Claude, Cursor or another AI agent</span>
            )}
          </Spot>
        </header>
        <Snippet finding={finding} />
        <Spot name="meaning" className="text space-y-6">
          {topic ? (
            <Meaning topic={topic} />
          ) : (
            <Part title="Why it matters">
              <p>{finding.why}</p>
            </Part>
          )}
        </Spot>
        <div className="text space-y-6">
          <Part title="How to fix it">
            <ol className="list-decimal space-y-1.5 pl-5">
              {finding.fix.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
            {finding.replacement && (
              <p>
                <span className="font-semibold">Move to: </span>
                {finding.replacement}
              </p>
            )}
          </Part>
          {finding.example ? (
            <Part title="For your file">
              <pre className="code px-4" tabIndex={0}>
                {finding.example}
              </pre>
            </Part>
          ) : (
            topic && <Before topic={topic} />
          )}
          {topic && <Timing topic={topic} />}
          <Part title="For specialists">
            {topic && <p>{finding.why}</p>}
            <p className="font-mono text-xs text-ink-2">
              {finding.ruleId}
              {finding.cwe && `  ${finding.cwe}`}
            </p>
          </Part>
        </div>
      </div>
    </article>
  );
}
