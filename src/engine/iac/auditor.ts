import { finish } from '../file.js';
import { fileKind, isLockfile } from '../filetype.js';
import type { IacFormat } from '../rules/iac-catalog.js';
import { scanSecrets } from '../rules/secrets.js';
import { compareFindings } from '../scorer.js';
import type { Finding, SourceFile } from '../types.js';
import { Audit } from './audit.js';
import { auditCompose, isCompose } from './compose.js';
import { auditDockerfile } from './docker.js';
import { auditKubernetes, isKubernetes } from './kubernetes.js';
import { TerraformModule } from './terraform.js';
import { parseYaml } from './yaml.js';

export interface HardenReport {
  findings: Finding[];
  /** Findings hidden by qrypsol-ignore comments. */
  suppressed: number;
  /** How many files of each format were checked. */
  formats: Partial<Record<IacFormat, number>>;
}

/** Checks files one by one, and Terraform files per folder once all of them are known. */
export class Auditor {
  private readonly modules = new Map<string, TerraformModule>();
  private readonly report: HardenReport = { findings: [], suppressed: 0, formats: {} };

  constructor(private readonly disabledRules: ReadonlySet<string>) {}

  add(file: SourceFile): void {
    if (/\.(?:tf|tfvars)$/i.test(file.path)) {
      const folder = file.path.slice(0, Math.max(0, file.path.lastIndexOf('/')));
      const module = this.modules.get(folder) ?? new TerraformModule();
      this.modules.set(folder, module);
      module.add(file);
      this.count('Terraform');
    } else if (fileKind(file.path, '') === 'docker') {
      this.collect(auditDockerfile(file));
      this.count('Dockerfile');
    } else if (/\.ya?ml$/i.test(file.path) && !isLockfile(file.path) && /services|apiVersion/.test(file.content)) {
      const documents = parseYaml(file.content);
      const audit = new Audit(file);
      if (isCompose(file.path, documents)) {
        auditCompose(audit, documents);
        this.count('Docker Compose');
      } else if (isKubernetes(documents)) {
        auditKubernetes(audit, documents);
        this.count('Kubernetes');
      }
      this.collect(audit);
    }
  }

  finish(): HardenReport {
    for (const module of this.modules.values()) for (const audit of module.run()) this.collect(audit);
    this.report.findings.sort(compareFindings);
    return this.report;
  }

  private count(format: IacFormat): void {
    this.report.formats[format] = (this.report.formats[format] ?? 0) + 1;
  }

  private collect({ file, findings: found, redactions }: Audit): void {
    if (found.length === 0) return;
    // The snippet can show lines around the finding, so everything the secret rules know is masked as well.
    const known = scanSecrets(file, fileKind(file.path, '')).redactions;
    const { findings, suppressed } = finish(file, found, [...known, ...redactions], this.disabledRules);
    for (const finding of findings) this.report.findings.push(finding);
    this.report.suppressed += suppressed;
  }
}

export function auditFiles(files: Iterable<SourceFile>, disabledRules: ReadonlySet<string> = new Set()): HardenReport {
  const auditor = new Auditor(disabledRules);
  for (const file of files) auditor.add(file);
  return auditor.finish();
}
