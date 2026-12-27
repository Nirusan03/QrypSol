import { RotateCw } from 'lucide-react';
import type { ReactNode } from 'react';
import type { Target } from '../../shared/api.js';
import type { JobControl } from '../bridge.js';
import { Failure, Header, PickButtons, Running } from '../parts.js';

interface Props<T> {
  title: string;
  intro: string;
  job: JobControl<T>;
  /** The project that is open in the app. */
  project: Target | null;
  onCheck: (target: Target) => void;
  detail: (result: T) => string;
  children: (result: T) => ReactNode;
}

/** The frame around checks that read a project: pick one, wait, look at the result. */
export function ProjectCheck<T extends { target: Target }>({ title, intro, job, project, onCheck, detail, children }: Props<T>): ReactNode {
  const { state } = job;
  if (state.status === 'running') return <Running label={state.label} progress={state.progress} onCancel={job.cancel} />;
  if (state.status === 'done') {
    const { target } = state.value;
    return (
      <div className="flex h-full flex-col">
        <Header title={`${title}: ${target.name}`} detail={detail(state.value)}>
          <button type="button" className="button" onClick={() => onCheck(target)}>
            <RotateCw aria-hidden="true" />
            Check again
          </button>
          <PickButtons onPick={onCheck} primary={false} />
        </Header>
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-6">{children(state.value)}</div>
      </div>
    );
  }
  return (
    <div className="flex h-full flex-col">
      <Header title={title} />
      <div className="flex flex-1 flex-col items-center justify-center gap-5 p-6 text-center">
        {state.status === 'failed' && <Failure message={state.message} />}
        <p className="max-w-[60ch] text-base text-dim">{intro}</p>
        <div className="flex gap-2">
          {project && (
            <button type="button" className="primary" onClick={() => onCheck(project)}>
              Check {project.name}
            </button>
          )}
          <PickButtons onPick={onCheck} primary={!project} />
        </div>
      </div>
    </div>
  );
}
