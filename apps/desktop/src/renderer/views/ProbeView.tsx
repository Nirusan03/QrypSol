import { CircleCheck, CircleHelp, X } from 'lucide-react';
import { type FormEvent, type ReactNode, useState } from 'react';
import type { ProbeCheck, ProbeView as Result } from '../../shared/api.js';
import type { JobControl } from '../bridge.js';
import { plural } from '../format.js';
import { Failure, Header, SeverityTag } from '../parts.js';

const TLS_CHECKS = new Set(['TLS version', 'Key exchange', 'Cipher suite', 'Certificate key', 'Certificate trust']);

export function ProbeView({ job }: { job: JobControl<Result> }): ReactNode {
  const [url, setUrl] = useState('https://');
  const { state } = job;
  const start = (address: string): void => {
    setUrl(address);
    void job.run(address, () => window.qrypsol.probe(address));
  };
  const submit = (event: FormEvent): void => {
    event.preventDefault();
    start(url.trim());
  };
  return (
    <div className="flex h-full flex-col">
      <Header title="Live server" />
      <div className="min-h-0 flex-1 space-y-6 overflow-y-auto p-6">
        <form className="flex max-w-3xl gap-2" onSubmit={submit}>
          <label className="flex-1">
            <span className="sr-only">Address</span>
            <input className="field w-full" type="text" inputMode="url" autoComplete="off" autoCorrect="off" autoFocus value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://example.com" />
          </label>
          {state.status === 'running' ? (
            <button type="button" className="button" onClick={job.cancel}>
              <X aria-hidden="true" />
              Cancel
            </button>
          ) : (
            <button type="submit" className="primary" disabled={/^(?:https:\/\/)?$/.test(url.trim())}>
              Check server
            </button>
          )}
        </form>
        {state.status === 'idle' && <p className="max-w-[66ch] text-dim">Connects to the server once and reads its TLS version, key exchange, cipher suite, certificate and security headers. This is the only part of the app that uses the network.</p>}
        {state.status === 'running' && <p role="status">Connecting to {state.label}</p>}
        {state.status === 'failed' && <Failure message={state.message} />}
        {state.status === 'done' && <Checks result={state.value} onProbe={start} />}
      </div>
    </div>
  );
}

function Checks({ result: { url, status, redirect, checks }, onProbe }: { result: Result; onProbe: (url: string) => void }): ReactNode {
  const open = checks.filter(({ result }) => result !== 'ok' && result !== 'unknown').length;
  return (
    <>
      <div>
        <h2 className="text text-base font-semibold">{url}</h2>
        <p className="text-dim">
          HTTP {status}. {open === 0 ? 'No problems found.' : `${plural(open, 'item needs', 'items need')} attention.`}
        </p>
        {redirect && (
          <p className="mt-2">
            This address redirects to <span className="text">{redirect}</span>.{' '}
            {redirect.startsWith('https:') && (
              <button type="button" className="text-accent hover:underline" onClick={() => onProbe(redirect)}>
                Check that one
              </button>
            )}
          </p>
        )}
      </div>
      <CheckList title="Connection" checks={checks.filter(({ name }) => TLS_CHECKS.has(name))} />
      <CheckList title="Security headers" checks={checks.filter(({ name }) => !TLS_CHECKS.has(name))} />
    </>
  );
}

const CheckList = ({ title, checks }: { title: string; checks: readonly ProbeCheck[] }): ReactNode => (
  <section aria-label={title}>
    <h2 className="mb-2 font-semibold">{title}</h2>
    <dl className="panel divide-y divide-line">
      {checks.map(({ name, value, result, advice }) => (
        <div key={name} className="grid grid-cols-[100px_220px_minmax(0,1fr)] gap-4 px-4 py-2.5">
          <span>
            {result === 'ok' ? (
              <span className="inline-flex items-center gap-2 text-dim">
                <CircleCheck className="size-4 text-good" aria-hidden="true" />
                Good
              </span>
            ) : result === 'unknown' ? (
              <span className="inline-flex items-center gap-2 text-dim">
                <CircleHelp className="size-4" aria-hidden="true" />
                Unknown
              </span>
            ) : (
              <SeverityTag severity={result} />
            )}
          </span>
          <dt className="font-medium">{name}</dt>
          <dd className="text min-w-0">
            <span className="line-clamp-3 [overflow-wrap:anywhere]">{value}</span>
            {advice && <span className="block text-dim">{advice}</span>}
          </dd>
        </div>
      ))}
    </dl>
  </section>
);
