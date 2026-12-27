import { type ReactNode, useState } from 'react';
import type { Algorithm, Library } from '../../shared/api.js';
import { list, plural } from '../format.js';
import { Empty, Header, Schedule } from '../parts.js';

const STATUS: Record<Algorithm['status'], { label: string; about: string; tone: string }> = {
  vulnerable: { label: 'Quantum-vulnerable', about: 'Safe today, broken by a large quantum computer', tone: 'text-critical' },
  weak: { label: 'Weak today', about: 'Already broken. Replace it now', tone: 'text-medium' },
  'quantum-safe': { label: 'Quantum-safe', about: 'Keep it', tone: 'text-good' },
};
const STATUSES = Object.keys(STATUS) as Algorithm['status'][];

export function Places({ places }: { places: readonly { file: string; line: number }[] }): ReactNode {
  const [showAll, setShowAll] = useState(false);
  const rest = places.length - 3;
  return (
    <span className="text font-mono text-xs text-ink-2">
      {(showAll ? places : places.slice(0, 3)).map(({ file, line }) => (
        <span key={`${file}:${line}`} className="block truncate" title={`${file}:${line}`}>
          {file}:{line}
        </span>
      ))}
      {rest > 0 && !showAll && (
        <button type="button" className="link font-sans" onClick={() => setShowAll(true)}>
          {rest} more
        </button>
      )}
    </span>
  );
}

const cell = 'px-5 py-3 align-top';
const headCell = 'px-5 py-2.5 text-xs font-medium text-ink-2';

export function CryptographyView({ algorithms }: { algorithms: readonly Algorithm[] }): ReactNode {
  const [status, setStatus] = useState<Algorithm['status'] | null>(null);
  const shown = status ? algorithms.filter((algorithm) => algorithm.status === status) : algorithms;
  return (
    <div className="flex h-full flex-col">
      <Header title="Cryptography" detail="Every algorithm in the project. The CBOM file holds the same list." />
      {algorithms.length === 0 ? (
        <Empty title="No cryptography found">This project does not use any algorithm that QrypSol knows. Its CBOM will be empty.</Empty>
      ) : (
        <div className="min-h-0 flex-1 space-y-7 overflow-y-auto p-7">
          <div className="panel p-7">
            <Schedule count={algorithms.filter(({ hasDeadline }) => hasDeadline).length} />
          </div>
          <div>
            <div className="mb-3 flex gap-2" role="group" aria-label="Status">
              <button type="button" aria-pressed={status === null} className={`button ${status === null ? 'border-brand bg-brand-soft' : ''}`} onClick={() => setStatus(null)}>
                All {algorithms.length}
              </button>
              {STATUSES.map((name) => (
                <button key={name} type="button" aria-pressed={status === name} title={STATUS[name].about} className={`button ${status === name ? 'border-brand bg-brand-soft' : ''}`} onClick={() => setStatus(status === name ? null : name)}>
                  {STATUS[name].label} {algorithms.filter((algorithm) => algorithm.status === name).length}
                </button>
              ))}
            </div>
            <table className="panel w-full table-fixed border-separate border-spacing-0 text-left">
              <thead>
                <tr>
                  <th scope="col" className={`${headCell} w-1/5`}>Algorithm</th>
                  <th scope="col" className={`${headCell} w-1/4`}>Status</th>
                  <th scope="col" className={`${headCell} w-1/4`}>Used for</th>
                  <th scope="col" className={headCell}>Where</th>
                </tr>
              </thead>
              <tbody>
                {shown.map(({ name, status: state, usages, places }) => (
                  <tr key={`${name} ${state}`} className="[&>*]:border-t [&>*]:border-line">
                    <th scope="row" className={`${cell} text font-semibold`}>{name}</th>
                    <td className={cell}>
                      <span className={`font-medium ${STATUS[state].tone}`}>{STATUS[state].label}</span>
                      <span className="block text-xs text-ink-2">{STATUS[state].about}</span>
                    </td>
                    <td className={`${cell} text-ink-2`}>{list(usages)}</td>
                    <td className={cell}>
                      <Places places={places} />
                    </td>
                  </tr>
                ))}
                {shown.length === 0 && (
                  <tr>
                    <td colSpan={4} className={`${cell} border-t border-line text-ink-2`}>
                      None in this project.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export function PackageTable({ libraries }: { libraries: readonly Library[] }): ReactNode {
  return (
    <table className="panel w-full table-fixed border-separate border-spacing-0 text-left">
      <thead>
        <tr>
          <th scope="col" className={`${headCell} w-1/3`}>Package</th>
          <th scope="col" className={`${headCell} w-1/3`}>Status</th>
          <th scope="col" className={headCell}>Where</th>
        </tr>
      </thead>
      <tbody>
        {libraries.map(({ label, status, isFine, vulnerabilities, places }) => (
          <tr key={`${label} ${places[0]?.file}`} className="[&>*]:border-t [&>*]:border-line">
            <th scope="row" className={`${cell} text truncate font-semibold`}>{label}</th>
            <td className={cell}>
              <span className={isFine ? 'text-ink-2' : 'font-medium text-medium'}>{status}</span>
              {vulnerabilities > 0 && <span className="block text-xs text-ink-2">{plural(vulnerabilities, 'known vulnerability', 'known vulnerabilities')}</span>}
            </td>
            <td className={cell}>
              <Places places={places} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export const packagesText = (libraries: readonly Library[]): string => `${plural(libraries.length, 'cryptographic package')}, ${libraries.filter(({ isFine }) => !isFine).length} with a problem`;
