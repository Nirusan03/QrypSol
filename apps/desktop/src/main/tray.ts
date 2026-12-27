import path from 'node:path';
import { Menu, nativeImage, Tray } from 'electron';
import type { WatchState } from '../shared/api.js';

export interface TrayActions {
  open: () => void;
  stop: () => void;
  quit: () => void;
}

/** Shows an icon in the menu bar or system tray while a folder is watched. */
export class WatchTray {
  private tray: Tray | undefined;

  constructor(
    private readonly resources: string,
    private readonly actions: TrayActions,
  ) {}

  update(state: WatchState): void {
    if (state.status === 'off') {
      this.tray?.destroy();
      this.tray = undefined;
      return;
    }
    if (!this.tray) {
      const isMac = process.platform === 'darwin';
      this.tray = new Tray(nativeImage.createFromPath(path.join(this.resources, isMac ? 'trayTemplate.png' : 'tray.png')));
      // On macOS, a click opens the menu.
      if (!isMac) this.tray.on('click', this.actions.open);
    }
    const count = state.status === 'on' ? state.alerts.length : 0;
    const status = state.status === 'starting' ? `Reading ${state.target.name}` : `Watching ${state.target.name}`;
    this.tray.setToolTip(`QrypSol: ${status}`);
    this.tray.setContextMenu(
      Menu.buildFromTemplate([
        { label: status, enabled: false },
        { label: count === 0 ? 'No new problems' : `${count} new ${count === 1 ? 'problem' : 'problems'}`, enabled: false },
        { type: 'separator' },
        { label: 'Open QrypSol', click: this.actions.open },
        { label: 'Stop watching', click: this.actions.stop },
        { type: 'separator' },
        { label: 'Quit QrypSol', click: this.actions.quit },
      ]),
    );
  }
}
