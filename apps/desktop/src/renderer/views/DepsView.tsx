import type { ReactNode } from 'react';
import type { DepsView as Result, Target } from '../../shared/api.js';
import type { JobControl } from '../bridge.js';
import { plural, seconds } from '../format.js';
import { FindingRow, Notes, Paged } from '../parts.js';
import { ProjectCheck } from './ProjectCheck.js';
import { Packages } from './ScanView.js';

export function DepsView({ job, project, onCheck }: { job: JobControl<Result>; project: Target | null; onCheck: (target: Target) => void }): ReactNode {
  return (
    <ProjectCheck
      title="Dependencies"
      intro="Reads package.json, package-lock.json, requirements.txt, pyproject.toml, go.mod and Cargo.toml, and finds packages with old, abandoned or quantum-vulnerable cryptography."
      job={job}
      project={project}
      onCheck={onCheck}
      detail={({ manifests, durationMs }) => (manifests.length === 0 ? 'No dependency files' : `${plural(manifests.length, 'dependency file')} in ${seconds(durationMs)}`)}
    >
      {({ manifests, findings, libraries, advisoriesDate, notes }) =>
        manifests.length === 0 ? (
          <p className="text-dim">No package.json, requirements.txt, pyproject.toml, go.mod or Cargo.toml was found in this project.</p>
        ) : (
          <>
            <p className="text max-w-[80ch] text-dim">
              Read {manifests.slice(0, 6).join(', ')}
              {manifests.length > 6 && ` and ${manifests.length - 6} more`}. The list of known vulnerabilities is part of the app and dates from {advisoriesDate}.
            </p>
            <Notes notes={notes} />
            <section aria-labelledby="deps-problems">
              <h2 id="deps-problems" className="mb-2 font-semibold">
                {findings.length === 0 ? 'No problems found' : plural(findings.length, 'problem')}
              </h2>
              {findings.length > 0 && (
                <div className="panel overflow-hidden">
                  <Paged items={findings} reset={findings} render={(finding) => <FindingRow key={finding.id} job="deps" finding={finding} />} />
                </div>
              )}
            </section>
            <section aria-labelledby="deps-packages">
              <h2 id="deps-packages" className="mb-2 font-semibold">
                Cryptographic packages
              </h2>
              <Packages libraries={libraries} />
            </section>
          </>
        )
      }
    </ProjectCheck>
  );
}
