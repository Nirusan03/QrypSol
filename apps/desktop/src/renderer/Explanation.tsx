import type { ReactNode } from 'react';
import { type Basic, type Example, type Topic, URGENCY } from '../../../../src/explain/index.js';

export const Part = ({ title, children }: { title: string; children: ReactNode }): ReactNode => (
  <section>
    <h3 className="mb-1 text-[15px] font-semibold">{title}</h3>
    <div className="max-w-[72ch] space-y-2">{children}</div>
  </section>
);

const Sample = ({ label, example, tone }: { label: string; example: Example; tone: string }): ReactNode => (
  <figure>
    <figcaption className="mb-1.5">
      <span className={`font-semibold ${tone}`}>{label}</span> <span className="ml-1 font-mono text-xs text-ink-2">{example.file}</span>
    </figcaption>
    <pre className="code px-4" tabIndex={0} aria-label={label}>
      {example.code}
    </pre>
  </figure>
);

export const Before = ({ topic }: { topic: Topic }): ReactNode => (
  <div className="space-y-4">
    <Sample label="Before" example={topic.bad} tone="text-critical" />
    <Sample label="After" example={topic.good} tone="text-good" />
  </div>
);

export const Meaning = ({ topic }: { topic: Topic }): ReactNode => (
  <>
    <Part title="In plain words">
      <p>{topic.what}</p>
      <p className="text-ink-2">{topic.like}</p>
    </Part>
    <Part title="What can happen">
      <p>{topic.harm}</p>
    </Part>
  </>
);

export const Timing = ({ topic }: { topic: Topic }): ReactNode => (
  <>
    <Part title={URGENCY[topic.urgency]}>
      <p>{topic.timing}</p>
    </Part>
    {topic.fine && (
      <Part title="When you can leave it">
        <p>{topic.fine}</p>
      </Part>
    )}
  </>
);

export const BasicText = ({ basic }: { basic: Basic }): ReactNode => (
  <div className="max-w-[72ch] space-y-3 text-[15px] leading-relaxed">
    {basic.text.map((part) => (
      <p key={part}>{part}</p>
    ))}
  </div>
);
