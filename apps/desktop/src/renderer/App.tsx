import { Container, Globe, History, type LucideIcon, Package, ScanSearch } from 'lucide-react';
import { type DragEvent, type ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import type { DepsView as DepsResult, HardenView as HardenResult, HistoryEntry, ProbeView as ProbeResult, ScanView as ScanResult, Target, WatchState } from '../shared/api.js';
import { useJob } from './bridge.js';
import { Wordmark } from './Wordmark.js';
import { DepsView } from './views/DepsView.js';
import { HardenView } from './views/HardenView.js';
import { HistoryView } from './views/HistoryView.js';
import { ProbeView } from './views/ProbeView.js';
import { ScanView } from './views/ScanView.js';

type View = 'scan' | 'harden' | 'probe' | 'deps' | 'history';
const VIEWS: { id: View; label: string; icon: LucideIcon }[] = [
  { id: 'scan', label: 'Scan project', icon: ScanSearch },
  { id: 'harden', label: 'Infrastructure', icon: Container },
  { id: 'probe', label: 'Live server', icon: Globe },
  { id: 'deps', label: 'Dependencies', icon: Package },
  { id: 'history', label: 'History and watch', icon: History },
];

const isMac = navigator.userAgent.includes('Mac');

export function App(): ReactNode {
  const [view, setView] = useState<View>('scan');
  const [project, setProject] = useState<Target | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [watch, setWatch] = useState<WatchState>({ status: 'off' });
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  const scan = useJob<ScanResult>('scan');
  const harden = useJob<HardenResult>('harden');
  const deps = useJob<DepsResult>('deps');
  const probe = useJob<ProbeResult>('probe');

  useEffect(() => {
    void window.qrypsol.listHistory().then(setHistory);
    void window.qrypsol.getWatch().then(setWatch);
    return window.qrypsol.onWatch(setWatch);
  }, []);

  const { run: runScan } = scan;
  const startScan = useCallback(
    async (target: Target) => {
      setView('scan');
      setDropError(null);
      setProject(target);
      await runScan(`Scanning ${target.name}`, () => window.qrypsol.scan(target.path));
      setHistory(await window.qrypsol.listHistory());
    },
    [runScan],
  );
  const startHarden = (target: Target): void => {
    setProject(target);
    void harden.run(`Checking the infrastructure of ${target.name}`, () => window.qrypsol.harden(target.path));
  };
  const startDeps = (target: Target): void => {
    setProject(target);
    void deps.run(`Checking the dependencies of ${target.name}`, () => window.qrypsol.auditDependencies(target.path));
  };

  // Dropping works everywhere in the window. Each part of the page sends its own enter and leave, so they are counted.
  const [isDragging, setDragging] = useState(false);
  const [dropError, setDropError] = useState<string | null>(null);
  const depth = useRef(0);
  const enter = (event: DragEvent): void => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    depth.current++;
    setDragging(true);
    setView((current) => (current === 'harden' || current === 'deps' ? current : 'scan'));
  };
  const leave = (): void => {
    depth.current = Math.max(0, depth.current - 1);
    if (depth.current === 0) setDragging(false);
  };
  const drop = async (event: DragEvent): Promise<void> => {
    event.preventDefault();
    depth.current = 0;
    setDragging(false);
    const [file] = event.dataTransfer.files;
    if (!file) return;
    const outcome = await window.qrypsol.useDropped(file);
    if (outcome.status === 'done') {
      if (view === 'harden') startHarden(outcome.value);
      else if (view === 'deps') startDeps(outcome.value);
      else await startScan(outcome.value);
    } else if (outcome.status === 'failed') {
      setView('scan');
      if (scan.state.status !== 'running') scan.reset();
      setDropError(outcome.message);
    }
  };

  const tick = (fingerprint: string, isDone: boolean): void => {
    const next = new Set(ticked);
    if (isDone) next.add(fingerprint);
    else next.delete(fingerprint);
    setTicked(next);
  };

  return (
    <div className="flex h-full" onDragEnter={enter} onDragLeave={leave} onDragOver={(event) => event.preventDefault()} onDrop={(event) => void drop(event)}>
      <aside className="drag flex w-56 shrink-0 flex-col border-r border-line bg-side">
        <Wordmark className={`mx-5 w-28 ${isMac ? 'mt-14' : 'mt-6'} mb-6`} />
        <nav aria-label="Views" className="flex-1 space-y-0.5 px-3 [-webkit-app-region:no-drag]">
          {VIEWS.map(({ id, label, icon: Icon }) => (
            <button key={id} type="button" aria-current={view === id ? 'page' : undefined} onClick={() => setView(id)} className={`flex w-full items-center gap-3 rounded-md px-2.5 py-1.5 text-left font-medium ${view === id ? 'bg-raised text-ink' : 'text-dim hover:bg-surface hover:text-ink'}`}>
              <Icon className="size-4 shrink-0" aria-hidden="true" />
              {label}
            </button>
          ))}
        </nav>
        {watch.status === 'on' && (
          <button type="button" onClick={() => setView('history')} className="mx-3 mb-3 flex items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs text-dim hover:bg-surface [-webkit-app-region:no-drag]">
            <span className={`size-2 shrink-0 rounded-full ${watch.alerts.length > 0 ? 'bg-critical' : 'bg-good'}`} />
            <span className="truncate">
              Watching {watch.target.name}
              {watch.alerts.length > 0 && `, ${watch.alerts.length} new`}
            </span>
          </button>
        )}
      </aside>
      <main className={`min-w-0 flex-1 ${isDragging ? 'shadow-[inset_0_0_0_2px_var(--color-accent)]' : ''}`}>
        {view === 'scan' && <ScanView job={scan} history={history} isDragging={isDragging} dropError={dropError} onOpen={(target) => void startScan(target)} />}
        {view === 'harden' && <HardenView job={harden} project={project} ticked={ticked} onTick={tick} onCheck={startHarden} />}
        {view === 'probe' && <ProbeView job={probe} />}
        {view === 'deps' && <DepsView job={deps} project={project} onCheck={startDeps} />}
        {view === 'history' && <HistoryView history={history} watch={watch} project={project} onHistory={setHistory} onOpen={(target) => void startScan(target)} />}
      </main>
    </div>
  );
}
