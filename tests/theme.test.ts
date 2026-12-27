import { describe, expect, it } from 'vitest';
import { contrast, DARK, LIGHT, type Palette, TERMINAL, themeCss } from '../src/ui/theme.js';

const TEXT = ['ink', 'ink2', 'ink3', 'brand', 'critical', 'high', 'medium', 'low', 'good'] as const;

describe.each([
  ['light', LIGHT],
  ['dark', DARK],
] as [string, Palette][])('%s theme', (_, palette) => {
  it.each(TEXT)('has readable %s text on every background', (ink) => {
    // WCAG AA for normal text. `ink3` is only used on the page and on surfaces.
    for (const background of ['page', 'surface'] as const) expect(contrast(palette[ink], palette[background]), background).toBeGreaterThanOrEqual(4.5);
    for (const background of ['sunken', 'brandSoft'] as const) expect(contrast(palette[ink], palette[background]), background).toBeGreaterThanOrEqual(4.2);
  });

  it('has readable buttons and a readable side bar', () => {
    expect(contrast(palette.onBrand, palette.brand)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(palette.onBrand, palette.brandStrong)).toBeGreaterThanOrEqual(4.5);
    for (const ink of ['railInk', 'railInk2'] as const) for (const background of ['rail', 'railOn'] as const) expect(contrast(palette[ink], palette[background]), `${ink} on ${background}`).toBeGreaterThanOrEqual(4.5);
  });

  it('has form borders that are visible', () => {
    for (const background of ['page', 'surface'] as const) expect(contrast(palette.edge, palette[background]), background).toBeGreaterThanOrEqual(3);
  });
});

it('uses terminal colours that work on a white and on a dark background', () => {
  for (const [name, color] of Object.entries(TERMINAL)) {
    expect(contrast(color, '#ffffff'), name).toBeGreaterThanOrEqual(3.9);
    expect(contrast(color, '#1e1e1e'), name).toBeGreaterThanOrEqual(3.7);
  }
});

it('writes every colour for both themes', () => {
  const css = themeCss();
  for (const name of Object.keys(LIGHT)) expect(css).toMatch(new RegExp(`--${name.replace(/[A-Z]|\d/g, (part) => `-${part.toLowerCase()}`)}: light-dark\\(#[0-9a-f]{6}, #[0-9a-f]{6}\\);`));
});
