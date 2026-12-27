import { useCallback, useEffect, useState } from 'react';
import type { Job, Outcome, Progress, QrypsolApi } from '../shared/api.js';

declare global {
  interface Window {
    readonly qrypsol: QrypsolApi;
  }
}

export type JobState<T> = { status: 'idle' } | { status: 'running'; label: string; progress?: Progress } | { status: 'done'; value: T } | { status: 'failed'; message: string };

export interface JobControl<T> {
  state: JobState<T>;
  run: (label: string, work: () => Promise<Outcome<T>>) => Promise<Outcome<T>>;
  cancel: () => void;
  reset: () => void;
}

/** Follows one kind of work in the main process. A cancelled run brings back what was there before. */
export function useJob<T>(job: Job): JobControl<T> {
  const [state, setState] = useState<JobState<T>>({ status: 'idle' });
  const [previous, setPrevious] = useState<JobState<T>>({ status: 'idle' });

  useEffect(
    () =>
      window.qrypsol.onProgress((progress) => {
        if (progress.job === job) setState((current) => (current.status === 'running' ? { ...current, progress } : current));
      }),
    [job],
  );

  const run = useCallback(async (label: string, work: () => Promise<Outcome<T>>) => {
    setState((current) => {
      if (current.status !== 'running') setPrevious(current);
      return { status: 'running', label };
    });
    const outcome = await work().catch((error: Error): Outcome<T> => ({ status: 'failed', message: error.message }));
    // A newer run has taken over, or `cancel` has already put the old state back.
    if (outcome.status !== 'cancelled') setState(outcome);
    return outcome;
  }, []);

  const cancel = useCallback(() => {
    void window.qrypsol.cancel(job);
    // The plan and the prompts of the previous run are gone in the main process, so its results would be half dead.
    setState(job === 'probe' ? previous : { status: 'idle' });
  }, [job, previous]);

  const reset = useCallback(() => setState({ status: 'idle' }), []);
  return { state, run, cancel, reset };
}
