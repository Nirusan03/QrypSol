import { auditDockerfile, readInstructions } from '../engine/iac/docker.js';
import type { Fixer } from './types.js';

export const dockerUser: Fixer = {
  id: 'docker-user',
  title: 'Container without root rights',
  ruleIds: ['iac/container-root'],
  tiers: ['review-required'],
  note: 'The app can no longer write to folders that belong to root, or use ports below 1024 on some systems. Build the image and start it once. Files that the app has to write need COPY --chown.',
  find: ({ file, kind }) => {
    if (kind !== 'docker') return [];
    const finding = auditDockerfile(file).findings.find(({ ruleId }) => ruleId === 'iac/container-root');
    if (!finding?.example) return [];
    const { content } = file;
    const instructions = readInstructions(content);
    const stage = instructions.slice(instructions.findLastIndex(({ name }) => name === 'FROM') + 1);
    const start = stage.find(({ name }) => name === 'CMD' || name === 'ENTRYPOINT');
    const at = start ? content.lastIndexOf('\n', start.start - 1) + 1 : content.length;
    const eol = content.includes('\r\n') ? '\r\n' : '\n';
    const setup = finding.example
      .split('\n')
      .filter((line) => !line.startsWith('#'))
      .map((line) => line.replace(/\bapp\b/g, 'appuser'));
    const text = setup.map((line) => line + eol).join('');
    return [
      {
        fixer: 'docker-user',
        ruleId: 'iac/container-root',
        tier: 'review-required',
        line: finding.line,
        title: `Runs as ${setup.at(-1)?.replace('USER ', '') ?? 'another user'} instead of root`,
        edits: [{ start: at, end: at, text: at === content.length && !content.endsWith('\n') ? eol + text : text }],
        targets: [{ ruleId: 'iac/container-root', line: finding.line }],
      },
    ];
  },
};
