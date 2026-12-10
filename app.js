import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { RsaService, AesService, messageHash } from './crypto.js';

const spec = JSON.parse(readFileSync(new URL('./openapi.json', import.meta.url)));
const rsa = new RsaService();
const aes = new AesService();

function respond(response, status, data) {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(data));
}

async function ciphertext(request) {
  let size = 0;
  const chunks = [];
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > 65536) throw new Error('Request too large');
    chunks.push(chunk);
  }
  const { ciphertext: value } = JSON.parse(Buffer.concat(chunks));
  if (typeof value !== 'string' || !value.length ||
      Buffer.from(value, 'base64').toString('base64') !== value) {
    throw new Error('Expected base64 ciphertext');
  }
  return value;
}

export function createApp({ ttlMs = Number(process.env.SESSION_TTL_MS ?? 60000), now = Date.now } = {}) {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 2147483647) {
    throw new RangeError('SESSION_TTL_MS must be an integer from 1 to 2147483647');
  }
  const keys = new Map();
  const sessions = new Map();
  let nextId = 1;

  return createServer(async (request, response) => {
    const path = request.url.split('?')[0];
    const publicKeyRoute = /^\/api\/crypto-keys\/rsa-public-key\/(\d+)$/.exec(path);
    try {
      if (request.method === 'GET' && path === '/openapi.json') {
        return respond(response, 200, spec);
      }
      if (request.method === 'POST' && path === '/api/crypto-keys/generate/rsa-keys') {
        const id = nextId++;
        keys.set(id, rsa.generateCryptoKeys());
        return respond(response, 200, { id });
      }
      if (request.method === 'GET' && publicKeyRoute) {
        const pair = keys.get(Number(publicKeyRoute[1]));
        if (!pair) return respond(response, 404, { error: 'RSA key not found' });
        return respond(response, 200, pair.publicKey.toString('base64'));
      }

      if (request.method === 'GET' && path === '/api/sessions') {
        const currentTime = now();
        const entries = Array.from(sessions, ([sessionId, session]) => ({
          sessionId,
          status: currentTime >= session.expiresAt ? 'expired' : 'active',
          expiresAt: new Date(session.expiresAt).toISOString(),
        }));
        return respond(response, 200, entries);
      }

      const rsaId = Number(request.headers['x-rsa-id']);
      const sessionId = request.headers['x-session-id'];
      if (request.method === 'POST' && path === '/api/sessions') {
        const pair = keys.get(rsaId);
        if (!pair) return respond(response, 404, { error: 'RSA key not found' });
        const data = JSON.parse(rsa.decrypt(pair.privateKey, await ciphertext(request)));
        const key = Buffer.from(data.key, 'base64');
        const iv = Buffer.from(data.iv, 'base64');
        if (typeof sessionId !== 'string' || !/^[0-9a-f-]{36}$/.test(sessionId) ||
            sessionId !== data.sessionId || key.length !== 32 || iv.length !== 12) {
          return respond(response, 400, { error: 'Invalid session data' });
        }
        if (sessions.has(sessionId)) return respond(response, 409, { error: 'Session exists' });
        const expiresAt = now() + ttlMs;
        sessions.set(sessionId, { key, rsaId, expiresAt });
        return respond(response, 201, { sessionId, expiresAt: new Date(expiresAt).toISOString() });
      }
      if (request.method === 'POST' && path === '/api/messages') {
        const session = sessions.get(sessionId);
        if (!session || session.rsaId !== rsaId) {
          return respond(response, 404, { error: 'Session not found' });
        }
        if (now() >= session.expiresAt) {
          return respond(response, 440, { error: 'Session expired' });
        }
        const encryptedMessage = await ciphertext(request);
        const receivedAt = now();
        if (receivedAt >= session.expiresAt) {
          return respond(response, 440, { error: 'Session expired' });
        }
        const message = aes.decrypt(session, encryptedMessage);
        const expectedHash = request.headers['x-hash'];
        if (typeof expectedHash !== 'string' || !/^[0-9a-f]{64}$/i.test(expectedHash) ||
            !timingSafeEqual(Buffer.from(expectedHash, 'hex'), Buffer.from(messageHash(message), 'hex'))) {
          return respond(response, 400, { error: 'Message integrity check failed' });
        }
        const reply = JSON.stringify({ message, receivedAt: new Date(receivedAt).toISOString() });
        const encrypted = aes.encrypt({ key: session.key, iv: randomBytes(12) }, reply);
        return respond(response, 200, { ciphertext: encrypted });
      }
      return respond(response, 404, { error: 'Endpoint not found' });
    } catch {
      return respond(response, 400, { error: 'Unable to process request data' });
    }
  });
}
