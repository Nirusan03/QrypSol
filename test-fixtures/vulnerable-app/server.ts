// INTENTIONALLY VULNERABLE. Test data for QrypSol. Every credential in this folder is fake.
import { exec } from 'node:child_process';
import * as nodeCrypto from 'node:crypto';
import { createHash as digest, createECDH } from 'node:crypto';
import https from 'node:https';
import { promisify } from 'node:util';
import cors from 'cors';
import express from 'express';
import jwt from 'jsonwebtoken';

const OPENAI_API_KEY = 'sk-proj-Zk3vQ9xLm2Rt7Yb4Wc8Nf5Hd1Jg6Ps0AaUeIo';
const stripe = { secretKey: 'sk_live_9aB3cD7eF1gH5jK2mN8p' };
const AWS_ACCESS_KEY_ID = 'AKIAQ7R2T9W4X6Y1Z8B3';

const TOKEN_SETTINGS = { algorithm: 'RS256', expiresIn: '30d' } as const;

const generateKeys = promisify(nodeCrypto.generateKeyPair);

const app = express();
app.use(cors({ origin: '*' }));

// A multi-line call through a namespace import: a line regex misses the algorithm.
export const legacyKeys = nodeCrypto.generateKeyPairSync(
  'rsa',
  {
    modulusLength: 1024,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  },
);

export async function deviceKey() {
  return generateKeys('ec', { namedCurve: 'prime256v1' });
}

// Renamed import.
export const etag = (body: string) => digest('md5').update(body).digest('hex');

export function passwordHash(password: string) {
  return nodeCrypto
    .createHash('sha1')
    .update(password)
    .digest('hex');
}

export function issueToken(user: { id: string }, privateKey: string) {
  return jwt.sign({ sub: user.id }, privateKey, TOKEN_SETTINGS);
}

export function verifyToken(token: string, publicKey: string) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256', 'ES256'] });
}

export function agree(peer: Buffer) {
  const ecdh = createECDH('secp384r1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peer);
}

export const seal = (key: Buffer, iv: Buffer) => nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
export const legacySeal = (key: Buffer, iv: Buffer) => nodeCrypto.createCipheriv('des-ede3-cbc', key, iv);

app.get('/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (_error, stdout) => res.send(stdout));
});

app.post('/calculate', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

https.createServer({ minVersion: 'TLSv1.1', ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA' }, app).listen(8443);

export { OPENAI_API_KEY, AWS_ACCESS_KEY_ID, stripe };
