/** Files QrypSol writes itself. Scanning them would report every finding twice. */
export const OUTPUT_FILES = {
  cbom: 'qrypsol-cbom.json',
  html: 'qrypsol-report.html',
  sarif: 'qrypsol.sarif',
  claude: 'CLAUDE_SECURITY_FIX.md',
  cursor: '.cursorrules-security',
  generic: 'QRYPSOL_FIX_PLAN.md',
} as const;
