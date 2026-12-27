import { contextBridge, ipcRenderer, type IpcRendererEvent, webUtils } from 'electron';
import { type Channel, channelName, COMMAND, type Command, PROGRESS, type Progress, type QrypsolApi, WATCH, type WatchState } from '../shared/api.js';

const call = <T>(channel: Channel, ...args: unknown[]): Promise<T> => ipcRenderer.invoke(channelName(channel), ...args) as Promise<T>;

function listen<T>(event: string, listener: (value: T) => void): () => void {
  // The page gets the value only. The event object would lead back to ipcRenderer.
  const handler = (_: IpcRendererEvent, value: T): void => listener(value);
  ipcRenderer.on(event, handler);
  return () => void ipcRenderer.off(event, handler);
}

/** Everything that the page can ask for. */
const api: QrypsolApi = {
  chooseFolder: () => call('chooseFolder'),
  chooseZip: () => call('chooseZip'),
  useDropped: async (file) => {
    // Only a file that the user really dropped has a path.
    const path = webUtils.getPathForFile(file);
    return path ? call('useDropped', path) : { status: 'failed', message: 'Drop a folder or a .zip archive from your computer.' };
  },
  openSample: () => call('openSample'),
  scan: (path) => call('scan', path),
  harden: (path) => call('harden', path),
  auditDependencies: (path) => call('auditDependencies', path),
  probe: (url) => call('probe', url),
  cancel: (job) => call('cancel', job),
  copyPlan: (agent) => call('copyPlan', agent),
  copyPrompt: (job, findingId) => call('copyPrompt', job, findingId),
  exportReport: (format) => call('exportReport', format),
  listHistory: () => call('listHistory'),
  removeHistory: (id) => call('removeHistory', id),
  clearHistory: () => call('clearHistory'),
  startWatch: (path) => call('startWatch', path),
  stopWatch: () => call('stopWatch'),
  getWatch: () => call('getWatch'),
  getSettings: () => call('getSettings'),
  setTheme: (theme) => call('setTheme', theme),
  setGuideDone: (isDone) => call('setGuideDone', isDone),
  openLink: (name) => call('openLink', name),
  onCommand: (listener) => listen<Command>(COMMAND, listener),
  onProgress: (listener) => listen<Progress>(PROGRESS, listener),
  onWatch: (listener) => listen<WatchState>(WATCH, listener),
};

contextBridge.exposeInMainWorld('qrypsol', api);
