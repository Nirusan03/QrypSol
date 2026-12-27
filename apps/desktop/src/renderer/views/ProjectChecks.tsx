import { RotateCw } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import type { DepsView, HardenView } from '../../shared/api.js';
import { Browser } from '../Browser.js';
import type { JobControl } from '../bridge.js';
import { plural, seconds } from '../format.js';
import { Empty, Failure, Header, Notes, Running } from '../parts.js';
import { PackageTable } from './CryptographyView.js';

const NAMES: Record<string, [string, string]> = {
  Dockerfile: ['Dockerfile', 'Dockerfiles'],
  'Docker Compose': ['Compose file', 'Compose files'],
  Kubernetes: ['Kubernetes manifest', 'Kubernetes manifests'],
  Terraform: ['Terraform file', 'Terraform files'],
};
const describe = (formats: HardenView['formats']): string =>
  Object.entries(formats)
    .map(([format, count]) => plural(count, ...(NAMES[format] ?? [format, format])))
    .join(', ');

/** Waiting, a failure, or the result of a check that belongs to the open project. */
function Frame<T>({ title, job, onAgain, detail, children }: { title: string; job: JobControl<T>; onAgain: () => void; detail: (result: T) => string; children: (result: T) => ReactNode }): ReactNode {
  const { state } = job;
  if (state.status === 'running') return <Running label={state.label} progress={state.progress} onCancel={job.cancel} />;
  return (
    <div className="flex h-full flex-col">
      <Header title={title} detail={state.status === 'done' ? detail(state.value) : undefined}>
        <button type="button" className="button" onClick={onAgain}>
          <RotateCw aria-hidden="true" />
          {state.status === 'idle' ? 'Check now' : 'Check again'}
        </button>
      </Header>
      {state.status === 'failed' && (
        <div className="p-7">
          <Failure message={state.message} />
        </div>
      )}
      {state.status === 'idle' && <Empty title="Not checked yet">The check was cancelled. Start it again with the button at the top.</Empty>}
      {state.status === 'done' && children(state.value)}
    </div>
  );
}

interface InfrastructureProps {
  job: JobControl<HardenView>;
  ticked: ReadonlySet<string>;
  onTick: (fingerprint: string, isDone: boolean) => void;
  onAgain: () => void;
}

export function InfrastructureView({ job, ticked, onTick, onAgain }: InfrastructureProps): ReactNode {
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <Frame title="Infrastructure" job={job} onAgain={onAgain} detail={({ formats, durationMs }) => (Object.keys(formats).length === 0 ? 'No infrastructure files' : `${describe(formats)} in ${seconds(durationMs)}`)}>
      {({ findings, formats, notes }) => {
        if (Object.keys(formats).length === 0) return <Empty title="No infrastructure files">QrypSol checks Dockerfiles, Compose files, Kubernetes manifests and Terraform. This project has none of them.</Empty>;
        const done = findings.filter(({ fingerprint }) => ticked.has(fingerprint)).length;
        return (
          <>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-line px-7 py-3">
              {findings.length === 0 ? (
                <p className="font-medium">No problems found.</p>
              ) : (
                <>
                  <progress className="sr-only" max={findings.length} value={done} aria-label="Fixes done" />
                  <div className="h-2 w-56 overflow-hidden rounded bg-line" aria-hidden="true">
                    <div className="grow h-full rounded bg-good" style={{ width: `${(done / findings.length) * 100}%` }} />
                  </div>
                  <p className="text-ink-2">
                    {done} of {plural(findings.length, 'fix', 'fixes')} ticked off. {done > 0 && 'Check again to confirm them.'}
                  </p>
                </>
              )}
              <Notes notes={notes} />
            </div>
            {findings.length > 0 && <Browser job="harden" findings={findings} selected={selected} onSelect={setSelected} byFile ticked={ticked} onTick={onTick} />}
          </>
        );
      }}
    </Frame>
  );
}

export function PackagesView({ job, onAgain }: { job: JobControl<DepsView>; onAgain: () => void }): ReactNode {
  const [selected, setSelected] = useState<string | null>(null);
  const [tab, setTab] = useState<'problems' | 'all'>('problems');
  return (
    <Frame title="Packages" job={job} onAgain={onAgain} detail={({ manifests, durationMs, advisoriesDate }) => (manifests.length === 0 ? 'No dependency files' : `${plural(manifests.length, 'dependency file')} in ${seconds(durationMs)}. List of known vulnerabilities from ${advisoriesDate}`)}>
      {({ manifests, findings, libraries, notes }) => {
        if (manifests.length === 0) return <Empty title="No dependency files">No package.json, requirements.txt, pyproject.toml, go.mod or Cargo.toml was found in this project.</Empty>;
        if (libraries.length === 0) return <Empty title="No cryptography packages">None of the {plural(manifests.length, 'dependency file')} names a package for cryptography. Use npm audit or a similar tool for all other packages.</Empty>;
        const tabs = [
          ['problems', `Problems (${findings.length})`],
          ['all', `All cryptography packages (${libraries.length})`],
        ] as const;
        return (
          <>
            <div role="tablist" aria-label="Packages" className="flex gap-6 border-b border-line bg-surface px-7">
              {tabs.map(([id, label]) => (
                <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => setTab(id)} className={`-mb-px border-b-2 py-2.5 font-medium ${tab === id ? 'border-brand text-ink' : 'border-transparent text-ink-2 hover:text-ink'}`}>
                  {label}
                </button>
              ))}
            </div>
            {tab === 'all' ? (
              <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-7">
                <PackageTable libraries={libraries} />
                <p className="text max-w-[90ch] text-ink-2">
                  Read from {manifests.slice(0, 6).join(', ')}
                  {manifests.length > 6 && ` and ${manifests.length - 6} more`}.
                </p>
                <Notes notes={notes} />
              </div>
            ) : findings.length === 0 ? (
              <Empty title="No problems found">All cryptography packages of this project are maintained, and have no known vulnerability in the list of QrypSol.</Empty>
            ) : (
              <Browser job="deps" findings={findings} selected={selected} onSelect={setSelected} />
            )}
          </>
        );
      }}
    </Frame>
  );
}
