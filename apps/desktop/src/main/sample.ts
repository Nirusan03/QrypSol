import { promises as fs } from 'node:fs';
import path from 'node:path';

/** The name is what the interface shows for the example project. */
export const SAMPLE_NAME = 'example-bookshop';

/** Made up. Put together here, so that no scanner takes the source of this app for a leak. */
const KEY = ['sk', 'live', 'Qm7Xc2Vb9Tn4Rk8Wp3Ls6Zd1'].join('_');

/** A small web shop with one or two mistakes of each kind. New users scan it to look around. */
const FILES: Record<string, string> = {
  'README.md': `# Bookshop

This small shop belongs to the guide of QrypSol. It has mistakes on purpose, and every key in it is made up.
Change the files if you like, and scan the folder again to see what happens to the grades.
QrypSol writes the original files again when you start the guide.
`,
  'package.json': `{
  "name": "bookshop",
  "private": true,
  "type": "module",
  "dependencies": {
    "cors": "2.8.5",
    "express": "5.1.0",
    "jsonwebtoken": "8.5.1",
    "stripe": "18.0.0"
  }
}
`,
  'src/checkout.js': `import Stripe from 'stripe';

// The key for real payments. It should come from the environment.
const stripe = new Stripe('${KEY}');

export const pay = (order) =>
  stripe.paymentIntents.create({ amount: order.total, currency: 'eur' });
`,
  'src/login.js': `import jwt from 'jsonwebtoken';

export const signIn = (user, privateKey) =>
  jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256', expiresIn: '1h' });
`,
  'src/covers.js': `import { createHash } from 'node:crypto';

// Finds out if somebody uploads the same cover twice.
export const fingerprint = (image) => createHash('md5').update(image).digest('hex');
`,
  'src/messages.js': `import { createECDH } from 'node:crypto';

// Customers and the shop agree on a key, then they encrypt their messages with it.
export function sharedKey(theirPublicKey) {
  const ours = createECDH('prime256v1');
  ours.generateKeys();
  return ours.computeSecret(theirPublicKey);
}
`,
  'src/server.js': `import cors from 'cors';
import express from 'express';

const app = express();
app.use(cors({ origin: '*' }));
app.listen(3000);
`,
  'deploy/nginx.conf': `server {
  listen 443 ssl;
  server_name bookshop.example;
  ssl_protocols TLSv1.2 TLSv1.3;
  location / { proxy_pass http://127.0.0.1:3000; }
}
`,
  Dockerfile: `FROM node:24
WORKDIR /app
COPY . .
RUN npm ci --omit=dev
CMD ["node", "src/server.js"]
`,
  'docker-compose.yml': `services:
  shop:
    build: .
    ports: ["3000:3000"]
  database:
    image: postgres:17
    ports: ["5432:5432"]
    environment:
      POSTGRES_PASSWORD: green-Lantern-Orchard-72
`,
};

/** Writes the example project into a folder of the app, and returns its path. */
export async function writeSample(parent: string): Promise<string> {
  const folder = path.join(parent, SAMPLE_NAME);
  await fs.rm(folder, { recursive: true, force: true });
  for (const [name, text] of Object.entries(FILES)) {
    const file = path.join(folder, name);
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, text);
  }
  return folder;
}
