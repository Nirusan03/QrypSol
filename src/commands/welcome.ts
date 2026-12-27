import { banner, color, command, heading, steps, textWidth, wrapText } from '../ui/terminal.js';

const MORE: readonly (readonly [command: string, text: string])[] = [
  ['harden .', 'Docker, Kubernetes and Terraform settings'],
  ['deps .', 'packages with known problems'],
  ['probe https://example.com', 'the encryption of a live website'],
  ['guard install', 'stop a commit that contains a key'],
  ['baseline create', 'accept old findings, report only new ones'],
];

/** Shown when QrypSol starts without a command, which is how most people first meet it. */
export function runWelcome(): void {
  const width = textWidth(process.stdout.columns);
  const column = Math.max(...MORE.map(([name]) => command(name).length));
  console.log(banner());
  console.log(
    [
      wrapText('QrypSol checks your project for leaked keys, dangerous code and cryptography that quantum computers will break. For each problem it says why it matters and how to fix it.', width),
      '',
      heading('Start here'),
      steps(
        [
          ['Go to the folder of your project', 'cd my-project'],
          ['Check it, and open the report', command('scan . --open')],
          ['Read about anything you do not know', command('explain')],
        ],
        width,
      ),
      '',
      heading('Then try'),
      ...MORE.map(([name, text]) => `  ${color.brand(command(name).padEnd(column))}  ${text}`),
      '',
      `Every command and option: ${command('--help')}`,
    ].join('\n'),
  );
}
