import {
  constants, generateKeyPairSync, publicEncrypt, privateDecrypt,
  randomBytes, createHash, createCipheriv, createDecipheriv,
} from 'node:crypto';

const oaep = { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };

export function messageHash(message) {
  return createHash('sha256').update(message, 'utf8').digest('hex');
}

export class RsaService {
  generateCryptoKeys() {
    return generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    });
  }

  encrypt(publicKey, text) {
    return publicEncrypt({
      ...oaep, key: publicKey, format: 'der', type: 'spki',
    }, Buffer.from(text)).toString('base64');
  }

  decrypt(privateKey, text) {
    return privateDecrypt({
      ...oaep, key: privateKey, format: 'der', type: 'pkcs8',
    }, Buffer.from(text, 'base64')).toString('utf8');
  }
}

export class AesService {
  generateSecretKey() {
    return { key: randomBytes(32), iv: randomBytes(12) };
  }

  encrypt({ key, iv }, text) {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const payload = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), payload]).toString('base64');
  }

  decrypt({ key }, text) {
    const payload = Buffer.from(text, 'base64');
    if (payload.length < 28) throw new Error('Invalid AES payload');
    const decipher = createDecipheriv('aes-256-gcm', key, payload.subarray(0, 12));
    decipher.setAuthTag(payload.subarray(12, 28));
    return Buffer.concat([decipher.update(payload.subarray(28)), decipher.final()]).toString('utf8');
  }
}
