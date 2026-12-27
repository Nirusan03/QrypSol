import { type DragEvent, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { problemsIn } from '../../../../src/reporters/problems.js';
import type { Command, DepsView, HardenView, HistoryEntry, Outcome, ProbeView as ProbeResult, ScanView, Settings, Target, Theme, WatchState } from '../shared/api.js';
import { Browser } from './Browser.js';
import { useJob } from './bridge.js';
import { plural } from './format.js';
import { GUIDE, GuideCard } from './Guide.js';
import { Empty, GuideSpot, Header, PickButtons, Running } from './parts.js';
import { PROJECT_VIEWS, type ProjectView, Rail, type View } from './Rail.js';
import { CryptographyView, packagesText } from './views/CryptographyView.js';
import { HistoryView } from './views/HistoryView.js';
import { HomeView } from './views/HomeView.js';
import { LearnView } from './views/LearnView.js';
import { OverviewView } from './views/OverviewView.js';
import { ProbeView } from './views/ProbeView.js';
import { InfrastructureView, PackagesView } from './views/ProjectChecks.js';
import { SettingsView } from './views/SettingsView.js';
import { WatchView } from './views/WatchView.js';
import { WelcomeView } from './views/WelcomeView.js';

const isProjectView = (view: View): view is ProjectView => (PROJECT_VIEWS as readonly View[]).includes(view);

export function App(): ReactNode {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [history, setHistory] = useState<HistoryEntry[] | null>(null);
  const [watch, setWatch] = useState<WatchState>({ status: 'off' });
  const [view, setView] = useState<View>('home');
  const [project, setProject] = useState<Target | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  const [guide, setGuide] = useState<number | null>(null);
  const scan = useJob<ScanView>('scan');
  const harden = useJob<HardenView>('harden');
  const deps = useJob<DepsView>('deps');
  const probe = useJob<ProbeResult>('probe');

  useEffect(() => {
    void window.qrypsol.getSettings().then(setSettings);
    void window.qrypsol.listHistory().then(setHistory);
    void window.qrypsol.getWatch().then(setWatch);
    return window.qrypsol.onWatch(setWatch);
  }, []);

  const { run: runScan } = scan;
  const { run: runHarden, cancel: cancelHarden } = harden;
  const { run: runDeps, cancel: cancelDeps } = deps;
  const startHarden = useCallback((target: Target) => runHarden(`Checking the infrastructure of ${target.name}`, () => window.qrypsol.harden(target.path)), [runHarden]);
  const startDeps = useCallback((target: Target) => runDeps(`Checking the packages of ${target.name}`, () => window.qrypsol.auditDependencies(target.path)), [runDeps]);

  /** Opens a project: the scan first, because its result is on the first page, then the two smaller checks. */
  const openProject = useCallback(
    async (target: Target): Promise<Outcome<ScanView>> => {
      cancelHarden();
      cancelDeps();
      setError(null);
      setSelected(null);
      setProject(target);
      setView('overview');
      const outcome = await runScan(`Scanning ${target.name}`, () => window.qrypsol.scan(target.path));
      if (outcome.status === 'done') {
        void startHarden(target);
        void startDeps(target);
      } else if (outcome.status === 'failed') {
        setProject(null);
        setError(outcome.message);
        setView('home');
      }
      setHistory(await window.qrypsol.listHistory());
      return outcome;
    },
    [cancelDeps, cancelHarden, runScan, startDeps, startHarden],
  );
  const cancelScan = (): void => {
    scan.cancel();
    setProject(null);
    setView('home');
  };

  const showStep = useCallback((step: number): void => {
    setGuide(step);
    setView(GUIDE[step]?.view ?? 'home');
  }, []);
  const startGuide = useCallback(async (): Promise<void> => {
    const sample = await window.qrypsol.openSample();
    if (sample.status === 'failed') setError(sample.message);
    if (sample.status !== 'done') return;
    if ((await openProject(sample.value)).status === 'done') showStep(0);
  }, [openProject, showStep]);
  const endGuide = useCallback((): void => {
    setGuide(null);
    void window.qrypsol.setGuideDone(true).then(setSettings);
  }, []);
  const changeTheme = (theme: Theme): void => void window.qrypsol.setTheme(theme).then(setSettings);

  useEffect(
    () =>
      window.qrypsol.onCommand((command: Command) => {
        const openFrom = (choose: () => Promise<Target | null>): Promise<unknown> => choose().then((target) => target && openProject(target));
        if (command === 'open-folder') void openFrom(() => window.qrypsol.chooseFolder());
        else if (command === 'open-zip') void openFrom(() => window.qrypsol.chooseZip());
        else if (command === 'scan-again') {
          if (project) void openProject(project);
        } else if (command === 'guide') void startGuide();
        else setView(command);
      }),
    [openProject, project, startGuide],
  );

  // Dropping works everywhere in the window. Each part of the page sends its own enter and leave, so they are counted.
  const [isDragging, setDragging] = useState(false);
  const depth = useRef(0);
  const enter = (event: DragEvent): void => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    depth.current++;
    setDragging(true);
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
    if (outcome.status === 'done') await openProject(outcome.value);
    else if (outcome.status === 'failed') {
      setView('home');
      setError(outcome.message);
    }
  };

  const tick = (fingerprint: string, isDone: boolean): void => {
    const next = new Set(ticked);
    if (isDone) next.add(fingerprint);
    else next.delete(fingerprint);
    setTicked(next);
  };

  const result = scan.state.status === 'done' ? scan.state.value : null;
  const findings = useMemo(() => problemsIn(result?.findings ?? []).flatMap((problem) => problem.findings), [result]);
  if (!settings || !history) return null;

  const dropping = { onDragEnter: enter, onDragLeave: leave, onDragOver: (event: DragEvent) => event.preventDefault(), onDrop: (event: DragEvent) => void drop(event) };
  const isNew = !settings.guideDone && history.length === 0 && view === 'home' && scan.state.status === 'idle' && guide === null && !error;
  if (isNew) {
    return (
      <main className="h-full" {...dropping}>
        <WelcomeView theme={settings.theme} onTheme={changeTheme} onGuide={() => void startGuide()} onOpen={(target) => void openProject(target)} onSkip={endGuide} />
      </main>
    );
  }

  const others = [
    ...(harden.state.status === 'done'
      ? [{ id: 'infrastructure' as const, label: 'Infrastructure', text: Object.keys(harden.state.value.formats).length === 0 ? 'No infrastructure files' : plural(harden.state.value.findings.length, 'problem') }]
      : []),
    ...(deps.state.status === 'done' ? [{ id: 'packages' as const, label: 'Packages', text: deps.state.value.manifests.length === 0 ? 'No dependency files' : packagesText(deps.state.value.libraries) }] : []),
  ];
  const counts: Partial<Record<ProjectView, number>> = {
    ...(result ? { findings: result.findings.length, cryptography: result.algorithms.length } : {}),
    ...(harden.state.status === 'done' ? { infrastructure: harden.state.value.findings.length } : {}),
    ...(deps.state.status === 'done' ? { packages: deps.state.value.findings.length } : {}),
  };

  const projectPage = (page: ProjectView): ReactNode => {
    if (scan.state.status === 'running') return <Running label={scan.state.label} progress={scan.state.progress} onCancel={cancelScan} />;
    if (!result || !project) {
      return (
        <div className="flex h-full flex-col">
          <Header title={{ overview: 'Overview', findings: 'Findings', cryptography: 'Cryptography', infrastructure: 'Infrastructure', packages: 'Packages' }[page]} />
          <Empty title="No project open" actions={<PickButtons onPick={(target) => void openProject(target)} />}>
            Open a folder or a .zip file, and QrypSol fills this page.
          </Empty>
        </div>
      );
    }
    switch (page) {
      case 'overview':
        return (
          <OverviewView
            result={result}
            others={others}
            onScan={() => void openProject(project)}
            onView={setView}
            onShow={(id) => {
              setSelected(id);
              setView('findings');
            }}
          />
        );
      case 'findings':
        return (
          <div className="flex h-full flex-col">
            <Header title="Findings" detail={`${plural(findings.length, 'problem')} in ${project.name}, the most urgent first`} />
            {findings.length === 0 ? <Empty title="Nothing found">No rule matched the files of this project. Turn on Watch folder to keep it that way.</Empty> : <Browser job="scan" findings={findings} selected={selected} onSelect={setSelected} />}
          </div>
        );
      case 'cryptography':
        return <CryptographyView algorithms={result.algorithms} />;
      case 'infrastructure':
        return <InfrastructureView job={harden} ticked={ticked} onTick={tick} onAgain={() => void startHarden(project)} />;
      case 'packages':
        return <PackagesView job={deps} onAgain={() => void startDeps(project)} />;
    }
  };

  return (
    <GuideSpot value={guide === null ? null : (GUIDE[guide]?.spot ?? null)}>
      <div className="flex h-full" {...dropping}>
        <Rail view={view} project={project} counts={counts} watch={watch} onView={setView} onGuide={() => void startGuide()} />
        <main className="relative min-w-0 flex-1">
          {view === 'home' && <HomeView history={history} isDragging={isDragging} error={error} onOpen={(target) => void openProject(target)} onSample={() => void startGuide()} />}
          {isProjectView(view) && projectPage(view)}
          {view === 'server' && <ProbeView job={probe} />}
          {view === 'watch' && <WatchView watch={watch} project={project && !project.isSample ? project : (history.find(({ target }) => target.kind === 'folder')?.target ?? null)} />}
          {view === 'history' && <HistoryView history={history} onHistory={setHistory} onOpen={(target) => void openProject(target)} />}
          {view === 'learn' && <LearnView />}
          {view === 'settings' && <SettingsView settings={settings} onTheme={changeTheme} onGuide={() => void startGuide()} />}
          {isDragging && view !== 'home' && (
            <div className="pointer-events-none absolute inset-0 z-30 grid place-items-center bg-page/90">
              <p className="rounded-xl border-2 border-dashed border-brand bg-brand-soft px-12 py-10 text-xl font-bold">Let go to open it</p>
            </div>
          )}
        </main>
        {guide !== null && <GuideCard step={guide} onStep={showStep} onEnd={endGuide} />}
      </div>
    </GuideSpot>
  );
}
