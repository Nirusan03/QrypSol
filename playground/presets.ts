// Vulnerable on purpose. The credentials are made up.

export interface Preset {
  id: string;
  label: string;
  type: string;
  code: string;
}

export const PRESETS: readonly Preset[] = [
  {
    id: 'node',
    label: 'Node.js sign-in',
    type: 'js',
    code: `import { createHash } from 'node:crypto';
import jwt from 'jsonwebtoken';

const SESSION_SECRET = 'm4nzanita-Lodge-Cobalt-58';

export function signIn(user: User, privateKey: string) {
  const avatar = createHash('md5').update(user.email).digest('hex');
  return jwt.sign({ sub: user.id, avatar }, privateKey, {
    algorithm: 'RS256',
    expiresIn: '30d',
  });
}

export function readSession(token: string) {
  return jwt.verify(token, SESSION_SECRET, { algorithms: ['HS256'] });
}

export function applyDiscount(rule: string, price: number) {
  return eval(\`\${price} \${rule}\`);
}
`,
  },
  {
    id: 'python',
    label: 'Python file signing',
    type: 'python',
    code: `import hashlib
import subprocess

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)


def fingerprint(path):
    with open(path, "rb") as file:
        return hashlib.md5(file.read()).hexdigest()


def sign(data):
    return private_key.sign(data, padding.PKCS1v15(), hashes.SHA1())


def archive(name):
    subprocess.run(f"tar czf backup.tgz {name}", shell=True)
`,
  },
  {
    id: 'nginx',
    label: 'Nginx with TLS 1.2',
    type: 'nginx',
    code: `server {
    listen 443 ssl;
    server_name shop.example.com;

    ssl_certificate     /etc/ssl/shop.crt;
    ssl_certificate_key /etc/ssl/shop.key;
    ssl_protocols       TLSv1.1 TLSv1.2;
    ssl_ciphers         ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;
    ssl_ecdh_curve      prime256v1;

    location /api/ {
        add_header Access-Control-Allow-Origin *;
        proxy_pass https://10.0.0.12:8443;
    }
}
`,
  },
  {
    id: 'docker',
    label: 'Dockerfile',
    type: 'docker',
    code: `FROM node:24-alpine
WORKDIR /app

ENV SESSION_SECRET=q7Rk2vXp9LmTz4Wc8NbY

RUN openssl req -x509 -nodes -days 3650 \\
      -newkey rsa:2048 -sha1 \\
      -keyout /etc/ssl/server.key \\
      -out /etc/ssl/server.crt \\
      -subj "/CN=shop.internal"

COPY . .
RUN npm install

USER root
EXPOSE 3000
CMD ["node", "server.js"]
`,
  },
];
