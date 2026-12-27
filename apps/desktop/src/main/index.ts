import path from 'node:path';
import { app, BrowserWindow, clipboard, dialog, ipcMain, Menu, type MenuItemConstructorOptions, Notification, protocol, session, shell } from 'electron';
import { type Channel, CHANNELS, channelName, PROGRESS, WATCH, type WatchAlert } from '../shared/api.js';
import { createHandlers, type Host } from './handlers.js';
import { HistoryStore } from './history.js';
import { isAllowedRequest, isOwnPage, PAGE, SCHEME, serveFile, webPreferences } from './security.js';
import { WatchTray } from './tray.js';
import { describeAlerts, FolderWatch } from './watcher.js';

const HERE = import.meta.dirname;
const DEV_SERVER = app.isPackaged ? undefined : process.env['ELECTRON_RENDERER_URL'];
const APP_ID = 'dev.qrypsol.desktop';

let window: BrowserWindow | undefined;
let isQuitting = false;
/** A notification without a reference loses its click handler. */
const shown = new Set<Notification>();

protocol.registerSchemesAsPrivileged([{ scheme: SCHEME, privileges: { standard: true, secure: true } }]);

function send(channel: string, value: unknown): void {
  if (window && !window.isDestroyed()) window.webContents.send(channel, value);
}

function openWindow(): void {
  if (window && !window.isDestroyed()) {
    if (window.isMinimized()) window.restore();
    window.show();
    window.focus();
    return;
  }
  const created = new BrowserWindow({
    width: 1240,
    height: 820,
    minWidth: 860,
    minHeight: 560,
    show: false,
    title: 'QrypSol',
    backgroundColor: '#10151f',
    autoHideMenuBar: true,
    ...(process.platform === 'darwin' ? { titleBarStyle: 'hiddenInset' as const, trafficLightPosition: { x: 18, y: 20 } } : {}),
    ...(process.platform === 'linux' ? { icon: path.join(HERE, '../../build/icon.png') } : {}),
    webPreferences: webPreferences(path.join(HERE, '../preload/index.cjs')),
  });
  window = created;
  created.once('ready-to-show', () => created.show());
  // While a folder is watched, the app goes on in the tray.
  created.on('close', (event) => {
    if (isQuitting || watch.state.status === 'off') return;
    event.preventDefault();
    created.hide();
  });
  created.on('closed', () => (window = undefined));
  void created.loadURL(DEV_SERVER ?? PAGE);
}

const watch = new FolderWatch({
  onState: (state) => {
    tray.update(state);
    send(WATCH, state);
    // Without the watch, a hidden window would keep the app running unseen.
    if (state.status === 'off' && window && !window.isVisible() && process.platform !== 'darwin') openWindow();
  },
  onAlerts: notify,
});

const tray = new WatchTray(path.join(HERE, '../../resources'), {
  open: openWindow,
  stop: () => watch.stop(),
  quit: () => app.quit(),
});

function notify(alerts: WatchAlert[]): void {
  const { state } = watch;
  if (state.status !== 'on' || !Notification.isSupported()) return;
  const notification = new Notification({ ...describeAlerts(state.target.name, alerts), urgency: alerts.some(({ severity }) => severity === 'CRITICAL') ? 'critical' : 'normal' });
  shown.add(notification);
  notification.on('click', openWindow);
  notification.on('close', () => shown.delete(notification));
  notification.on('failed', () => shown.delete(notification));
  notification.show();
}

const pick = async (options: Electron.OpenDialogOptions): Promise<string | null> => {
  const { filePaths } = await (window ? dialog.showOpenDialog(window, options) : dialog.showOpenDialog(options));
  return filePaths[0] ?? null;
};
const host: Host = {
  pickFolder: () => pick({ title: 'Select a project folder', properties: ['openDirectory'] }),
  pickZip: () => pick({ title: 'Select a zip archive', properties: ['openFile'], filters: [{ name: 'Zip archives', extensions: ['zip'] }] }),
  pickSavePath: async (suggested) => {
    const options = { defaultPath: suggested };
    const { filePath, canceled } = await (window ? dialog.showSaveDialog(window, options) : dialog.showSaveDialog(options));
    return canceled || !filePath ? null : filePath;
  },
  copy: (text) => clipboard.writeText(text),
  open: (url) => shell.openExternal(url),
  onProgress: (progress) => send(PROGRESS, progress),
};

function menu(): Menu {
  const isMac = process.platform === 'darwin';
  const template: MenuItemConstructorOptions[] = [
    ...(isMac ? [{ role: 'appMenu' as const }] : [{ label: 'File', submenu: [{ role: 'quit' as const }] }]),
    { role: 'editMenu' },
    { label: 'View', submenu: [{ role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }, { type: 'separator' }, { role: 'togglefullscreen' }, ...(app.isPackaged ? [] : [{ role: 'toggleDevTools' as const }])] },
    { role: 'windowMenu' },
  ];
  return Menu.buildFromTemplate(template);
}

function secure(): void {
  const { defaultSession } = session;
  protocol.handle(SCHEME, ({ url }) => serveFile(path.join(HERE, '../renderer'), url));
  defaultSession.webRequest.onBeforeRequest(({ url }, callback) => callback({ cancel: !isAllowedRequest(url, DEV_SERVER) }));
  defaultSession.setPermissionRequestHandler((_, __, callback) => callback(false));
  defaultSession.setPermissionCheckHandler(() => false);
}

app.on('web-contents-created', (_, contents) => {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  contents.on('will-navigate', (event) => event.preventDefault());
  contents.on('will-attach-webview', (event) => event.preventDefault());
});

if (app.requestSingleInstanceLock()) {
  app.setAppUserModelId(APP_ID);
  app.on('second-instance', openWindow);
  app.on('activate', openWindow);
  app.on('before-quit', () => (isQuitting = true));
  app.on('will-quit', () => watch.stop());
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
  void app.whenReady().then(() => {
    secure();
    Menu.setApplicationMenu(menu());
    const handlers = createHandlers({ host, watch, history: new HistoryStore(path.join(app.getPath('userData'), 'history.json')) });
    for (const channel of CHANNELS) register(channel, handlers[channel]);
    openWindow();
  });
} else {
  app.quit();
}

function register(channel: Channel, handler: (...args: unknown[]) => Promise<unknown>): void {
  ipcMain.handle(channelName(channel), ({ senderFrame }, ...args: unknown[]) => {
    if (!senderFrame || senderFrame.parent !== null || !isOwnPage(senderFrame.url, DEV_SERVER)) throw new Error('Unknown sender');
    return handler(...args);
  });
}
