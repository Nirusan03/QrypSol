/** Files QrypSol writes itself. Scanning them would report every finding twice. */
export const OUTPUT_FILES = {
  cbom: 'qrypsol-cbom.json',
  html: 'qrypsol-report.html',
  sarif: 'qrypsol.sarif',
  pdf: 'qrypsol-audit-report.pdf',
  claude: 'CLAUDE_SECURITY_FIX.md',
  cursor: '.cursorrules-security',
  generic: 'QRYPSOL_FIX_PLAN.md',
  workspaceHtml: 'qrypsol-workspace.html',
  workspaceCbom: 'qrypsol-workspace-cbom.json',
  certsCbom: 'qrypsol-certs-cbom.json',
  attestation: 'qrypsol-attestation.json',
  attestationKey: 'qrypsol-attestation.pub.pem',
} as const;

/** Unlike the reports, this one belongs in Git. */
export const BASELINE_FILE = '.qrypsol-baseline.json';
