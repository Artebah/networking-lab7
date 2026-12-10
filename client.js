import { randomBytes, randomUUID } from 'node:crypto';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { RsaService, AesService, messageHash } from './crypto.js';

const rsa = new RsaService();
const aes = new AesService();

async function request(base, path, method = 'GET', headers = {}, body) {
  const response = await fetch(new URL(path, base), {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10000),
  });
  const data = await response.json();
  if (!response.ok) {
    const error = new Error(`HTTP ${response.status}: ${data.error}`);
    error.status = response.status;
    throw error;
  }
  return data;
}

export async function openSession(base) {
  const { id } = await request(base, '/api/crypto-keys/generate/rsa-keys', 'POST');
  const publicKey = await request(base, `/api/crypto-keys/rsa-public-key/${id}`);
  const { key, iv } = aes.generateSecretKey();
  const sessionId = randomUUID();
  const headers = { 'x-rsa-id': String(id), 'x-session-id': sessionId };
  const data = JSON.stringify({
    sessionId, key: key.toString('base64'), iv: iv.toString('base64'),
  });
  await request(base, '/api/sessions', 'POST', headers, {
    ciphertext: rsa.encrypt(Buffer.from(publicKey, 'base64'), data),
  });

  let nextIv = iv;
  return {
    sessionId,
    async send(message) {
      const messageIv = nextIv;
      nextIv = randomBytes(12);
      const reply = await request(base, '/api/messages', 'POST', { ...headers, 'x-hash': messageHash(message) }, {
        ciphertext: aes.encrypt({ key, iv: messageIv }, message),
      });
      return JSON.parse(aes.decrypt({ key }, reply.ciphertext));
    },
  };
}

export function createMessenger(base) {
  let session;
  return async function send(message) {
    session ??= await openSession(base);
    let renewed = false;
    try {
      const reply = await session.send(message);
      return { ...reply, sessionId: session.sessionId, renewed };
    } catch (error) {
      if (error.status !== 440) throw error;
      session = undefined;
    }
    session = await openSession(base);
    renewed = true;
    const reply = await session.send(message);
    return { ...reply, sessionId: session.sessionId, renewed };
  };
}

async function main() {
  const base = process.argv[2] ?? 'http://127.0.0.1:8080';
  const input = createInterface({ input: process.stdin, output: process.stdout });
  const send = createMessenger(base);
  input.setPrompt('Повідомлення (/exit для виходу): ');
  input.prompt();
  for await (const line of input) {
    if (line.trim() === '/exit') {
      input.close();
      break;
    }
    try {
      const reply = await send(line);
      if (reply.renewed) console.log('HTTP 440: створено нову сесію, повідомлення надіслано повторно.');
      const localTime = new Date(reply.receivedAt).toLocaleString('uk-UA');
      console.log(`Сесія ${reply.sessionId} | ${localTime} | ${reply.message}`);
    } catch (error) {
      console.error(error.message);
      process.exitCode = 1;
    }
    if (process.stdin.isTTY) input.prompt();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
