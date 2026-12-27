import { BookOpen, Boxes, Compass, Eye, FolderOpen, Gauge, Globe, History, KeyRound, type LucideIcon, Package, Settings, TriangleAlert } from 'lucide-react';
import type { ReactNode } from 'react';
import type { Target, WatchState } from '../shared/api.js';
import { Logo } from './Logo.js';

export const PROJECT_VIEWS = ['overview', 'findings', 'cryptography', 'infrastructure', 'packages'] as const;
export type ProjectView = (typeof PROJECT_VIEWS)[number];
export type View = 'home' | ProjectView | 'server' | 'watch' | 'history' | 'learn' | 'settings';

const PROJECT: Record<ProjectView, { label: string; icon: LucideIcon }> = {
  overview: { label: 'Overview', icon: Gauge },
  findings: { label: 'Findings', icon: TriangleAlert },
  cryptography: { label: 'Cryptography', icon: KeyRound },
  infrastructure: { label: 'Infrastructure', icon: Boxes },
  packages: { label: 'Packages', icon: Package },
};
const TOOLS: { id: View; label: string; icon: LucideIcon }[] = [
  { id: 'server', label: 'Server check', icon: Globe },
  { id: 'watch', label: 'Watch folder', icon: Eye },
  { id: 'history', label: 'History', icon: History },
  { id: 'learn', label: 'Learn', icon: BookOpen },
];

interface Props {
  view: View;
  project: Target | null;
  counts: Partial<Record<ProjectView, number>>;
  watch: WatchState;
  onView: (view: View) => void;
  onGuide: () => void;
}

const isMac = navigator.userAgent.includes('Mac');

export function Rail({ view, project, counts, watch, onView, onGuide }: Props): ReactNode {
  const item = (id: View, label: string, Icon: LucideIcon, detail?: ReactNode): ReactNode => (
    <button key={id} type="button" aria-current={view === id ? 'page' : undefined} onClick={() => onView(id)} className={`flex h-[34px] w-full items-center gap-3 rounded-lg px-3 text-left font-medium ${view === id ? 'bg-rail-on text-rail-ink' : 'text-rail-ink-2 hover:text-rail-ink'}`}>
      <Icon className="size-4 shrink-0" aria-hidden="true" />
      <span className="flex-1 truncate">{label}</span>
      {detail}
    </button>
  );
  const news = watch.status === 'on' ? watch.alerts.length : 0;
  return (
    <aside className={`drag flex w-[232px] shrink-0 flex-col bg-rail text-rail-ink ${isMac ? 'pt-14' : 'pt-6'}`}>
      <div className="flex items-center gap-2.5 px-5 text-[17px] font-bold tracking-[-0.012em]">
        <Logo className="size-7" />
        QrypSol
      </div>
      <nav aria-label="Views" className="mt-6 min-h-0 flex-1 space-y-6 overflow-y-auto px-3 pb-4 [-webkit-app-region:no-drag]">
        <div>{item('home', 'Open a project', FolderOpen)}</div>
        <div className="space-y-0.5" role="group" aria-label="Project">
          <p className={`truncate px-3 pb-1.5 text-xs ${project ? 'font-semibold text-rail-ink' : 'text-rail-ink-2'}`} title={project?.path}>
            {project ? project.name : 'No project open'}
          </p>
          {PROJECT_VIEWS.map((id) => item(id, PROJECT[id].label, PROJECT[id].icon, counts[id] === undefined ? undefined : <span className="text-xs tabular-nums">{counts[id].toLocaleString('en')}</span>))}
        </div>
        <div className="space-y-0.5" role="group" aria-label="Tools">
          {TOOLS.map(({ id, label, icon }) =>
            item(
              id,
              label,
              icon,
              id === 'watch' && watch.status === 'on' ? (
                <span className="flex items-center gap-1.5 text-xs tabular-nums">
                  {news > 0 && `${news} new`}
                  <span className={`size-2 rounded-full ${news > 0 ? 'bg-[#ff7285]' : 'bg-[#4bd396]'}`} />
                </span>
              ) : undefined,
            ),
          )}
        </div>
      </nav>
      <div className="space-y-0.5 border-t border-rail-on p-3 [-webkit-app-region:no-drag]">
        <button type="button" onClick={onGuide} className="flex h-[34px] w-full items-center gap-3 rounded-lg px-3 text-left font-medium text-rail-ink-2 hover:text-rail-ink">
          <Compass className="size-4 shrink-0" aria-hidden="true" />
          Guide
        </button>
        {item('settings', 'Settings', Settings)}
      </div>
    </aside>
  );
}
