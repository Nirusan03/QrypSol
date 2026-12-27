// The look of QrypSol in one place: report, website, desktop app and terminal use these colours.

/** What each colour is for. Every text colour is readable on `page` and `surface`. */
export interface Palette {
  /** Behind everything. */
  page: string;
  /** Panels, tables and dialogs. */
  surface: string;
  /** Code, inputs and quiet areas. */
  sunken: string;
  /** Thin separators. */
  line: string;
  /** Borders of controls, visible enough to find them. */
  edge: string;
  ink: string;
  ink2: string;
  ink3: string;
  /** Links, main buttons and the current selection. Nothing else is this blue. */
  brand: string;
  brandStrong: string;
  brandSoft: string;
  onBrand: string;
  /** Side bar and page header: deep blue in both themes. */
  rail: string;
  railOn: string;
  railInk: string;
  railInk2: string;
  critical: string;
  high: string;
  medium: string;
  low: string;
  good: string;
}

export const LIGHT: Palette = {
  page: '#f3f6fd',
  surface: '#ffffff',
  sunken: '#e9effb',
  line: '#d3def1',
  edge: '#7689b0',
  ink: '#0a1a3c',
  ink2: '#435479',
  ink3: '#5d6e94',
  brand: '#1450d8',
  brandStrong: '#0d3eaf',
  brandSoft: '#e0eaff',
  onBrand: '#ffffff',
  rail: '#0b2a78',
  railOn: '#1a41a3',
  railInk: '#ffffff',
  railInk2: '#c3d3fa',
  critical: '#c4183a',
  high: '#b84a05',
  medium: '#8a5f00',
  low: '#47628c',
  good: '#0a7347',
};

export const DARK: Palette = {
  page: '#0a1328',
  surface: '#101c38',
  sunken: '#070e1f',
  line: '#22345a',
  edge: '#6078a8',
  ink: '#e9effc',
  ink2: '#abbad9',
  ink3: '#8798bd',
  brand: '#7aa7ff',
  brandStrong: '#a3c2ff',
  brandSoft: '#172d5e',
  onBrand: '#071126',
  rail: '#0b1d4a',
  railOn: '#1b387f',
  railInk: '#ffffff',
  railInk2: '#b4c7f3',
  critical: '#ff7285',
  high: '#ff9d5c',
  medium: '#f2c14b',
  low: '#9db3d8',
  good: '#4bd396',
};

/** A program cannot ask for the background of a terminal, so each colour has to work on white and on black. */
export const TERMINAL = {
  brand: '#2f74f5',
  critical: '#e0393f',
  high: '#c9600f',
  medium: '#a97400',
  low: '#6a7a99',
  good: '#1b8f5a',
} as const;

const variable = (name: string): string => `--${name.replace(/[A-Z]|\d/g, (part) => `-${part.toLowerCase()}`)}`;

/** Follows the system until the page sets `data-theme` to light or dark. */
export function themeCss(): string {
  const colors = (Object.keys(LIGHT) as (keyof Palette)[]).map((name) => `  ${variable(name)}: light-dark(${LIGHT[name]}, ${DARK[name]});`);
  return `:root {
  color-scheme: light dark;
${colors.join('\n')}
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI Variable Text", "Segoe UI", Ubuntu, Cantarell, "Noto Sans", Roboto, sans-serif;
  --mono: ui-monospace, "SF Mono", Menlo, "Cascadia Code", Consolas, "Ubuntu Mono", "DejaVu Sans Mono", monospace;
}
:root[data-theme="light"] { color-scheme: light; }
:root[data-theme="dark"] { color-scheme: dark; }`;
}

function luminance(hex: string): number {
  const [red = 0, green = 0, blue = 0] = [1, 3, 5].map((start) => {
    const channel = Number.parseInt(hex.slice(start, start + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

/** Contrast ratio as WCAG defines it, from 1 to 21. */
export function contrast(first: string, second: string): number {
  const [light = 0, dark = 0] = [luminance(first), luminance(second)].sort((a, b) => b - a);
  return (light + 0.05) / (dark + 0.05);
}

/** The logo: a Q that is also a magnifier and a keyhole. Drawn on a 32 by 32 grid. */
export const LOGO_PATHS =
  '<circle cx="16" cy="15" r="7.8" fill="none" stroke="currentColor" stroke-width="3.2"/><circle cx="16" cy="13.4" r="2.1" fill="currentColor"/><path d="M16 13.4v4.2" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/><path d="M20.6 20.4l3.8 4" stroke="currentColor" stroke-width="3.2" stroke-linecap="round"/>';

/** The logo as a white drawing on a blue tile. Decorative: the name always stands next to it. */
export const logoSvg = (size: number, tile = '#1450d8'): string =>
  `<svg class="logo" width="${size}" height="${size}" viewBox="0 0 32 32" aria-hidden="true" style="color:#fff"><rect width="32" height="32" rx="7.5" fill="${tile}"/>${LOGO_PATHS}</svg>`;
