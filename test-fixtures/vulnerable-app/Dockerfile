# INTENTIONALLY VULNERABLE. Test data for QrypSol.
FROM node:20-alpine
WORKDIR /app

ARG NPM_TOKEN
ENV JWT_ALGORITHM=RS256 \
    SESSION_SECRET=q7Rk2vXp9LmTz4Wc8NbY

RUN openssl req -x509 -nodes -days 3650 \
      -newkey rsa:2048 \
      -sha1 \
      -keyout /etc/ssl/server.key \
      -out /etc/ssl/server.crt \
      -subj "/CN=legacy.internal"
RUN openssl dhparam -out /etc/ssl/dh.pem 1024
RUN ssh-keygen -t ecdsa -f /root/.ssh/id_ecdsa -N ""
RUN echo "d41d8cd98f00b204e9800998ecf8427e  empty" | md5sum -c -

COPY . .
CMD ["node", "server.js"]
