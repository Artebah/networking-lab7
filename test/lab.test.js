import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { RsaService, AesService, messageHash } from '../crypto.js';
import { createApp } from '../app.js';
import { openSession, createMessenger } from '../client.js';

test('RSA OAEP encrypts and decrypts UTF-8', () => {
  const rsa = new RsaService();
  const { publicKey, privateKey } = rsa.generateCryptoKeys();
  const encrypted = rsa.encrypt(publicKey, 'Вітаю');
  assert.equal(rsa.decrypt(privateKey, encrypted), 'Вітаю');
  assert.throws(() => rsa.decrypt(privateKey, 'AAAA'));
});

test('AES GCM round trip and tamper detection', () => {
  const aes = new AesService();
  const key = aes.generateSecretKey();
  const encrypted = aes.encrypt(key, 'Повідомлення 🔐');
  assert.equal(aes.decrypt(key, encrypted), 'Повідомлення 🔐');
  const tampered = Buffer.from(encrypted, 'base64');
  tampered[12] ^= 1;
  assert.throws(() => aes.decrypt(key, tampered.toString('base64')));
});

test('HTTP client establishes a session and exchanges two encrypted messages', async (t) => {
  const server = createApp().listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  const absent = await fetch(base + '/api/crypto-keys/rsa-public-key/999');
  assert.equal(absent.status, 404);
  const spec = await (await fetch(base + '/openapi.json')).json();
  assert.ok(spec.paths['/api/messages']);
  const session = await openSession(base);
  for (const message of ['Перше повідомлення', 'Друге повідомлення']) {
    const reply = await session.send(message);
    assert.equal(reply.message, message);
    assert.ok(Number.isFinite(Date.parse(reply.receivedAt)));
  }
});


test('HTTP 440 renews the session and resends the same message', async (t) => {
  let time = Date.UTC(2026, 11, 11);
  const ttlMs = 60000;
  const base = await startServer(t, { now: () => time, ttlMs });
  const send = createMessenger(base);
  const first = await send('Перше повідомлення');
  assert.equal(first.renewed, false);
  time += ttlMs;
  const second = await send('Повідомлення після завершення сесії');
  assert.equal(second.renewed, true);
  assert.equal(second.message, 'Повідомлення після завершення сесії');
  assert.notEqual(second.sessionId, first.sessionId);
  assert.deepEqual(await (await fetch(base + '/api/sessions')).json(), [
    { sessionId: first.sessionId, status: 'expired', expiresAt: new Date(time).toISOString() },
    { sessionId: second.sessionId, status: 'active', expiresAt: new Date(time + ttlMs).toISOString() },
  ]);
});

test('valid AES ciphertext with an incorrect or absent SHA-256 is rejected', async (t) => {
  const base = await startServer(t);
  const { id } = await (await fetch(base + '/api/crypto-keys/generate/rsa-keys', { method: 'POST' })).json();
  const publicKey = await (await fetch(base + '/api/crypto-keys/rsa-public-key/' + id)).json();
  const sessionId = randomUUID();
  const headers = { 'x-rsa-id': String(id), 'x-session-id': sessionId, 'content-type': 'application/json' };
  const aes = new AesService();
  const { key, iv } = aes.generateSecretKey();
  const parameters = JSON.stringify({ sessionId, key: key.toString('base64'), iv: iv.toString('base64') });
  const registered = await fetch(base + '/api/sessions', {
    method: 'POST', headers, body: JSON.stringify({
      ciphertext: new RsaService().encrypt(Buffer.from(publicKey, 'base64'), parameters),
    }),
  });
  assert.equal(registered.status, 201);
  const body = JSON.stringify({ ciphertext: aes.encrypt({ key, iv }, 'Оригінальний текст') });
  for (const extra of [{}, { 'x-hash': messageHash('Інший текст') }]) {
    const reply = await fetch(base + '/api/messages', {
      method: 'POST', headers: { ...headers, ...extra }, body,
    });
    assert.equal(reply.status, 400);
    assert.equal((await reply.json()).error, 'Message integrity check failed');
  }
});

async function startServer(t, options) {
  const server = createApp(options).listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  return `http://127.0.0.1:${server.address().port}`;
}

