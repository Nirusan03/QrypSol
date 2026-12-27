import { Search } from 'lucide-react';
import { type ReactNode, useMemo, useState } from 'react';
import { type Basic, BASICS, findExplanations, TOPIC_GROUPS, type Topic, type TopicGroup, TOPICS } from '../../../../../src/explain/index.js';
import { ruleMeta } from '../../../../../src/engine/rules/catalog.js';
import { BasicText, Before, Meaning, Part, Timing } from '../Explanation.js';
import { Header } from '../parts.js';

type Entry = Topic | Basic;
const isTopic = (entry: Entry): entry is Topic => 'group' in entry;

/** Every explanation, also for things that are not in the open project. */
export function LearnView(): ReactNode {
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Entry>(BASICS[0] as Basic);
  const groups = useMemo((): [string, readonly Entry[]][] => {
    if (query.trim()) return [['Best match first', findExplanations(query).flatMap(({ topic, basic }) => topic ?? basic ?? [])]];
    return [['Good to know first', BASICS], ...(Object.keys(TOPIC_GROUPS) as TopicGroup[]).map((group): [string, Entry[]] => [TOPIC_GROUPS[group], TOPICS.filter((topic) => topic.group === group)])];
  }, [query]);
  const found = groups[0]?.[1] ?? [];
  const current = query.trim() && !found.includes(selected) ? found[0] : selected;
  return (
    <div className="flex h-full flex-col">
      <Header title="Learn" detail="What the findings mean, in plain words. No knowledge of security needed." />
      <div className="flex min-h-0 flex-1">
        <div className="flex w-[clamp(280px,34%,400px)] shrink-0 flex-col border-r border-line bg-surface">
          <label className="relative m-4 block">
            <span className="sr-only">Search the explanations</span>
            <Search className="absolute top-[9px] left-3 size-4 text-ink-3" aria-hidden="true" />
            <input type="search" className="field w-full pl-9" placeholder="For example jwt, md5 or docker" value={query} onChange={(event) => setQuery(event.target.value)} />
          </label>
          <nav aria-label="Explanations" className="min-h-0 flex-1 overflow-y-auto pb-4">
            {groups.map(([title, entries]) => (
              <section key={title} aria-label={title} className="mb-4">
                <h2 className="px-5 pb-1 text-xs font-semibold text-ink-2">{title}</h2>
                {entries.length === 0 && <p className="px-5 text-ink-2">Nothing matches. Try one word, such as the name of an algorithm.</p>}
                {entries.map((entry) => (
                  <button key={entry.id} type="button" aria-current={entry === current ? 'true' : undefined} onClick={() => setSelected(entry)} className={`block w-full px-5 py-1.5 text-left focus-visible:-outline-offset-2 ${entry === current ? 'bg-brand-soft font-semibold' : 'hover:bg-sunken'}`}>
                    {entry.title}
                  </button>
                ))}
              </section>
            ))}
          </nav>
        </div>
        {current && (
          <article key={current.id} className="text min-w-0 flex-1 overflow-y-auto" aria-label={current.title}>
            <div className="max-w-[800px] space-y-6 px-8 pt-7 pb-14">
              <h2 className="text-[22px] leading-tight font-bold tracking-[-0.015em]">{current.title}</h2>
              {isTopic(current) ? (
                <>
                  <Meaning topic={current} />
                  <Part title="Why QrypSol shows it">
                    <p>{current.seen}</p>
                  </Part>
                  <Before topic={current} />
                  <Timing topic={current} />
                  <Part title={current.rules.length === 1 ? 'The steps' : 'The steps for each case'}>
                    {current.rules.map((rule) => {
                      const { title, fix, replacement } = ruleMeta(rule);
                      return (
                        <details key={rule} open={current.rules.length === 1} className="border-t border-line pt-2">
                          <summary className="font-medium">
                            {title} <span className="ml-1 font-mono text-xs font-normal text-ink-2">{rule}</span>
                          </summary>
                          <ol className="my-2 list-decimal space-y-1.5 pl-9">
                            {fix.map((step) => (
                              <li key={step}>{step}</li>
                            ))}
                          </ol>
                          {replacement && <p className="mb-2 pl-4">Move to {replacement}</p>}
                        </details>
                      );
                    })}
                  </Part>
                </>
              ) : (
                <BasicText basic={current} />
              )}
            </div>
          </article>
        )}
      </div>
    </div>
  );
}
