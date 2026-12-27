import { type ReactNode, useState } from 'react';
import type { Finding, HardenView as Result, Target } from '../../shared/api.js';
import type { JobControl } from '../bridge.js';
import { groupBy, plural, seconds } from '../format.js';
import { Advice, Notes, Paged, SeverityTag } from '../parts.js';
import { ProjectCheck } from './ProjectCheck.js';

interface Props {
  job: JobControl<Result>;
  project: Target | null;
  /** Fingerprints of the fixes that the user has ticked off. */
  ticked: ReadonlySet<string>;
  onTick: (fingerprint: string, isDone: boolean) => void;
  onCheck: (target: Target) => void;
}

const NAMES: Record<string, [string, string]> = {
  Dockerfile: ['Dockerfile', 'Dockerfiles'],
  'Docker Compose': ['Compose file', 'Compose files'],
  Kubernetes: ['Kubernetes manifest', 'Kubernetes manifests'],
  Terraform: ['Terraform file', 'Terraform files'],
};
const describe = (formats: Result['formats']): string =>
  Object.entries(formats)
    .map(([format, count]) => plural(count, ...(NAMES[format] ?? [format, format])))
    .join(', ');

export function HardenView({ job, project, ticked, onTick, onCheck }: Props): ReactNode {
  return (
    <ProjectCheck
      title="Infrastructure"
      intro="Finds containers that run as root, open ports, unencrypted storage and passwords in Dockerfiles, Compose files, Kubernetes manifests and Terraform."
      job={job}
      project={project}
      onCheck={onCheck}
      detail={({ formats, durationMs }) => (Object.keys(formats).length === 0 ? 'No infrastructure files' : `${describe(formats)} in ${seconds(durationMs)}`)}
    >
      {({ findings, formats, notes }) => {
        if (Object.keys(formats).length === 0) return <p className="text-dim">No Dockerfiles, Compose files, Kubernetes manifests or Terraform files were found in this project.</p>;
        const done = findings.filter(({ fingerprint }) => ticked.has(fingerprint)).length;
        return (
          <>
            {findings.length === 0 ? (
              <p>No problems found.</p>
            ) : (
              <div className="flex items-center gap-4">
                <progress className="sr-only" max={findings.length} value={done} aria-label="Fixes done" />
                <div className="h-2 w-64 overflow-hidden rounded-full bg-raised" aria-hidden="true">
                  <div className="h-full bg-good transition-[width]" style={{ width: `${(done / findings.length) * 100}%` }} />
                </div>
                <p className="text-dim">
                  {done} of {plural(findings.length, 'fix', 'fixes')} ticked off. {done > 0 && 'Check again to confirm them.'}
                </p>
              </div>
            )}
            <Notes notes={notes} />
            {groupBy(findings, ({ file }) => file).map(([file, items]) => (
              <section key={file} aria-label={file}>
                <h2 className="mb-2 font-mono text-[13px] font-semibold">{file}</h2>
                <ul className="panel overflow-hidden">
                  <Paged items={items} reset={findings} render={(finding) => <Item key={finding.id} finding={finding} isDone={ticked.has(finding.fingerprint)} onTick={onTick} />} />
                </ul>
              </section>
            ))}
          </>
        );
      }}
    </ProjectCheck>
  );
}

function Item({ finding, isDone, onTick }: { finding: Finding; isDone: boolean; onTick: Props['onTick'] }): ReactNode {
  const [isOpen, setOpen] = useState(false);
  return (
    <li className="border-b border-line last:border-b-0">
      <div className="flex items-center gap-3 px-4 hover:bg-raised">
        <input type="checkbox" className="size-4 accent-good" checked={isDone} onChange={(event) => onTick(finding.fingerprint, event.target.checked)} aria-label={`${finding.title} is fixed`} />
        <button type="button" aria-expanded={isOpen} onClick={() => setOpen(!isOpen)} className="grid min-w-0 flex-1 grid-cols-[88px_minmax(0,1fr)_auto] items-center gap-3 py-2.5 text-left">
          <SeverityTag severity={finding.severity} />
          <span className={`truncate ${isDone ? 'text-faint line-through' : ''}`}>
            <span className="font-medium">{finding.title}</span>
            {finding.subject && <span className="ml-2 font-mono text-xs text-dim">{finding.subject}</span>}
          </span>
          <span className="font-mono text-xs text-dim">line {finding.line}</span>
        </button>
      </div>
      {isOpen && (
        <div className="px-4 pt-1 pb-4 pl-11">
          <Advice job="harden" finding={finding} />
        </div>
      )}
    </li>
  );
}
