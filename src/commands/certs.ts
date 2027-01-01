import { auditCerts, type CertRun } from '../certs/audit.js';
import { OUTPUT_FILES } from '../engine/outputs.js';
import type { Severity } from '../engine/types.js';
import { buildCertCbom } from '../reporters/cert-cbom.js';
import { renderCerts } from '../reporters/certs.js';
import { banner } from '../reporters/terminal.js';
import { applyGate } from './gate.js';
import { writeFiles } from './output.js';
import { startSpinner } from './spinner.js';

export interface CertsCommandOptions {
  /** Also write a CBOM with every certificate and key. */
  cbom?: boolean;
  output: string;
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
}

/** Returns whether a finding reaches the --fail-on threshold. */
export async function runCerts(target: string, { cbom, output, failOn }: CertsCommandOptions): Promise<boolean> {
  console.log(banner());
  const spinner = startSpinner('Reading certificates and keys');
  let run: CertRun;
  try {
    run = await auditCerts(target, {
      onProgress: (files, file) => {
        spinner.text = `Reading certificates and keys (${files}) ${file}`;
      },
    });
  } finally {
    spinner.stop();
  }
  const [written] = cbom ? await writeFiles(output, [{ label: 'CBOM', name: OUTPUT_FILES.certsCbom, content: `${JSON.stringify(buildCertCbom(run), null, 2)}\n` }]) : [];
  console.log(renderCerts(run, written?.path, process.stdout.columns));
  return applyGate(run.findings, failOn ?? run.failOn);
}
