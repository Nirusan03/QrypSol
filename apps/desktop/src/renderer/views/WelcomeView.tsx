import type { ReactNode } from 'react';
import type { Target, Theme } from '../../shared/api.js';
import { Logo } from '../Logo.js';
import { PickButtons } from '../parts.js';
import { ThemeChoice } from './SettingsView.js';

const FACTS = [
  ['It looks for leaked keys and unsafe code', 'A password or API key in your code works for everyone who can read the file.'],
  ['It lists your cryptography', 'Some of it is broken today. Some will be broken by quantum computers, and has an end date.'],
  ['It explains and helps to fix', 'Each problem comes with the reason in plain words, the steps, and a prompt for your AI agent.'],
] as const;

/** The first thing that a new user sees. */
export function WelcomeView({ theme, onTheme, onGuide, onOpen, onSkip }: { theme: Theme; onTheme: (theme: Theme) => void; onGuide: () => void; onOpen: (target: Target) => void; onSkip: () => void }): ReactNode {
  return (
    <div className="grid h-full grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
      <div className="drag flex flex-col justify-center overflow-y-auto bg-rail px-[clamp(40px,6vw,88px)] py-14 text-rail-ink">
        <Logo className="size-14 shrink-0" />
        <h1 className="mt-7 text-[42px] leading-[1.06] font-bold tracking-[-0.03em]">Welcome to QrypSol</h1>
        <p className="mt-4 max-w-[44ch] text-base text-rail-ink-2">QrypSol checks the code of your project for security problems. You do not need to know anything about security. Your code stays on this computer.</p>
        <div className="mt-8 [-webkit-app-region:no-drag]">
          <button type="button" className="h-11 rounded-lg bg-rail-ink px-6 text-[15px] font-semibold text-[#0b2a78] hover:bg-rail-ink-2" onClick={onGuide}>
            Show me with an example
          </button>
          <p className="mt-4 text-rail-ink-2">
            It takes two minutes.{' '}
            <button type="button" className="font-medium text-rail-ink underline underline-offset-3" onClick={onSkip}>
              Skip the introduction
            </button>
          </p>
        </div>
      </div>
      <div className="flex flex-col justify-center overflow-y-auto px-[clamp(32px,5vw,72px)] py-14">
        <dl className="divide-y divide-line border-y border-line">
          {FACTS.map(([title, text]) => (
            <div key={title} className="py-5">
              <dt className="text-base font-semibold">{title}</dt>
              <dd className="mt-1 text-ink-2">{text}</dd>
            </div>
          ))}
        </dl>
        <div className="mt-7 space-y-5">
          <div>
            <p className="mb-2 font-medium">Colours</p>
            <ThemeChoice theme={theme} onTheme={onTheme} />
          </div>
          <div>
            <p className="mb-2 font-medium">Start with your own project</p>
            <div className="flex gap-2">
              <PickButtons onPick={onOpen} primary={false} />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
