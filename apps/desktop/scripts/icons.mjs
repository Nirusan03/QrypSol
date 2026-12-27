// Draws every icon from build/icon.svg. Run it after changing the drawing: npm run icons
import { readFileSync, writeFileSync } from 'node:fs';
import { Resvg } from '@resvg/resvg-js';

const file = (path) => new URL(`../${path}`, import.meta.url);
const svg = readFileSync(file('build/icon.svg'), 'utf8');
const inner = svg.slice(svg.indexOf('>') + 1, svg.lastIndexOf('</svg>'));

const png = (source, size) => Buffer.from(new Resvg(source, { fitTo: { mode: 'width', value: size } }).render().asPng());
/** macOS draws a shadow around its icons and expects the plate to fill 824 of 1024 units. */
const mac = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024"><g transform="translate(100 100) scale(${824 / 1024})">${inner}</g></svg>`;

/** An ICO file is a list of PNG images behind a small directory. */
function ico(sizes) {
  const images = sizes.map((size) => png(svg, size));
  const header = Buffer.alloc(6 + 16 * images.length);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  let offset = header.length;
  images.forEach((image, i) => {
    const at = 6 + 16 * i;
    // 256 does not fit into a byte and is written as 0.
    header.writeUInt8(sizes[i] % 256, at);
    header.writeUInt8(sizes[i] % 256, at + 1);
    header.writeUInt16LE(1, at + 4);
    header.writeUInt16LE(32, at + 6);
    header.writeUInt32LE(image.length, at + 8);
    header.writeUInt32LE(offset, at + 12);
    offset += image.length;
  });
  return Buffer.concat([header, ...images]);
}

/** An ICNS file is a list of PNG images, each with a type that stands for its size. */
function icns(types) {
  const chunks = Object.entries(types).map(([type, size]) => {
    const image = png(mac, size);
    const head = Buffer.alloc(8);
    head.write(type, 'latin1');
    head.writeUInt32BE(image.length + 8, 4);
    return Buffer.concat([head, image]);
  });
  const head = Buffer.alloc(8);
  head.write('icns', 'latin1');
  head.writeUInt32BE(8 + chunks.reduce((sum, chunk) => sum + chunk.length, 0), 4);
  return Buffer.concat([head, ...chunks]);
}

// The menu bar of macOS wants one color with transparency, and picks light or dark itself.
const drawing = /<g [^>]*>([^]*)<\/g>/.exec(svg)[1];
const tray = (color) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="5.5 5 20 20">${drawing.replaceAll('#ffffff', color)}</svg>`;

const outputs = {
  'build/icon.png': png(svg, 1024),
  'build/icon.ico': ico([16, 24, 32, 48, 64, 128, 256]),
  'build/icon.icns': icns({ icp4: 16, icp5: 32, ic11: 32, ic12: 64, ic07: 128, ic13: 256, ic08: 256, ic14: 512, ic09: 512, ic10: 1024 }),
  'resources/trayTemplate.png': png(tray('#000000'), 18),
  'resources/trayTemplate@2x.png': png(tray('#000000'), 36),
  'resources/tray.png': png(svg, 32),
  '../../extensions/vscode-qrypsol/icon.png': png(svg, 256),
};
for (const [name, content] of Object.entries(outputs)) {
  writeFileSync(file(name), content);
  console.log(`${name}  ${content.length} bytes`);
}
