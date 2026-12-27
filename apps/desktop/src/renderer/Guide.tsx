import { X } from 'lucide-react';
import { type ReactNode, useEffect, useRef } from 'react';
import type { View } from './Rail.js';

export interface GuideStep {
  view: View;
  /** Name of the `Spot` that gets a frame. */
  spot: string;
  title: string;
  text: string;
}

/** The tour through the example project, in the order in which a real scan is read. */
export const GUIDE: readonly GuideStep[] = [
  { view: 'overview', spot: 'grades', title: 'Two grades', text: 'Security hygiene is about problems that somebody can use today. Quantum readiness is about cryptography that is broken or has an end date. One critical problem is enough for an F, so do not worry about a bad first grade.' },
  { view: 'overview', spot: 'schedule', title: 'The end dates', text: 'Quantum computers will break RSA and elliptic curves. NIST, the US standards body, therefore retires them in two steps. You have time, but large projects need it.' },
  { view: 'overview', spot: 'start', title: 'What to do first', text: 'The most urgent subjects, with the worst at the top. In this shop, a real payment key stands in the code. If you only have ten minutes, fix number one.' },
  { view: 'findings', spot: 'list', title: 'Every problem in one list', text: 'The shape shows how serious it is: octagon, triangle, diamond, circle. Click a problem, or move with the arrow keys. The search finds files, rules and algorithms.' },
  { view: 'findings', spot: 'meaning', title: 'The explanation', text: 'Never heard of it? Every problem is explained in plain words: what it is, what can happen, how soon to fix it, the steps, and the code before and after.' },
  { view: 'findings', spot: 'prompt', title: 'Let an AI agent help', text: 'This button copies a message for Claude, Cursor or another agent. It names the file, the reason and the steps. Keys are blacked out. You can also fix it by hand.' },
  { view: 'home', spot: 'open', title: 'Now your own project', text: 'Drop your project folder here, or choose it. QrypSol changes nothing in it. You find this guide again in the side bar, and all explanations under Learn.' },
];

interface Props {
  step: number;
  onStep: (step: number) => void;
  onEnd: () => void;
}

/** A small window at the corner. Everything behind it can still be used. */
export function GuideCard({ step, onStep, onEnd }: Props): ReactNode {
  const current = GUIDE[step] as GuideStep;
  const isLast = step === GUIDE.length - 1;
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => title.current?.focus({ preventScroll: true }), [step]);
  return (
    <section
      key={step}
      role="dialog"
      aria-labelledby="guide-title"
      onKeyDown={(event) => event.key === 'Escape' && onEnd()}
      className="rise fixed right-6 bottom-6 z-40 w-[372px] rounded-2xl bg-rail p-6 text-rail-ink shadow-[0_24px_60px_-12px_rgb(4_14_46/0.6)] ring-1 ring-rail-on"
    >
      <div className="flex items-center justify-between text-rail-ink-2">
        <span className="text-xs">
          Step {step + 1} of {GUIDE.length}
        </span>
        <button type="button" className="-m-1 rounded p-1 hover:text-rail-ink" aria-label="End the guide" onClick={onEnd}>
          <X className="size-4" aria-hidden="true" />
        </button>
      </div>
      <h2 id="guide-title" ref={title} tabIndex={-1} className="mt-2 text-lg font-bold tracking-[-0.01em] outline-none">
        {current.title}
      </h2>
      <p className="mt-1.5 text-rail-ink-2">{current.text}</p>
      <div className="mt-5 flex items-center justify-between">
        <button type="button" className="font-medium text-rail-ink-2 hover:text-rail-ink disabled:invisible" disabled={step === 0} onClick={() => onStep(step - 1)}>
          Back
        </button>
        <button type="button" className="h-[34px] rounded-lg bg-rail-ink px-5 font-semibold text-[#0b2a78] hover:bg-rail-ink-2" onClick={() => (isLast ? onEnd() : onStep(step + 1))}>
          {isLast ? 'Finish' : 'Next'}
        </button>
      </div>
    </section>
  );
}
