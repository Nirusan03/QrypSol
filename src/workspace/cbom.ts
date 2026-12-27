import { assetRef, buildCbom } from '../reporters/cbom.js';
import { combine, projectName, type WorkspaceRun } from './scan.js';

interface Cbom {
  metadata: { component: { 'bom-ref': string } };
  components: object[];
  dependencies: { ref: string; dependsOn?: string[]; provides?: string[] }[];
}

/** One CBOM for the whole workspace. Each algorithm and package is listed once, and each project says which ones it uses. */
export function buildWorkspaceCbom(run: WorkspaceRun): object {
  const cbom = buildCbom(combine(run)) as Cbom;
  const root = cbom.metadata.component['bom-ref'];
  const projects = run.projects.map((project) => ({ project, ref: `project:${encodeURIComponent(project.path)}` }));
  return {
    ...cbom,
    components: [
      ...projects.map(({ project, ref }) => ({
        type: 'application',
        'bom-ref': ref,
        name: projectName(project),
        properties: [
          { name: 'qrypsol:workspaceRank', value: String(project.rank) },
          { name: 'qrypsol:securityHygieneScore', value: String(project.result.scores.security.score) },
          { name: 'qrypsol:securityHygieneGrade', value: project.result.scores.security.grade },
          { name: 'qrypsol:quantumReadinessScore', value: String(project.result.scores.quantum.score) },
          { name: 'qrypsol:quantumReadinessGrade', value: project.result.scores.quantum.grade },
        ],
      })),
      ...cbom.components,
    ],
    dependencies: [
      { ref: root, dependsOn: projects.map(({ ref }) => ref) },
      ...projects.map(({ project: { result }, ref }) => ({ ref, dependsOn: [...new Set([...result.assets.map(assetRef), ...result.libraries.map(({ purl }) => purl)])] })),
      ...cbom.dependencies.filter((dependency) => dependency.ref !== root),
    ],
  };
}
