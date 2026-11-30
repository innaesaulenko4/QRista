const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname, '..');
const variant = process.argv[2] || 'debug';
const source = fs.readFileSync(path.join(root,
  'app/build/generated/source/buildConfig', variant, 'ru/diploma/qrshield/BuildConfig.java'), 'utf8');
function field(name) {
  const found = source.match(new RegExp(name + ' = "([^"]+)"'));
  if (!found) throw new Error('Missing encrypted credential field');
  return Buffer.from(found[1], 'base64');
}
const payload = field('YANDEX_KEY_CIPHER');
const decipher = crypto.createDecipheriv('aes-256-gcm', field('YANDEX_KEY_WRAPPING'), field('YANDEX_KEY_IV'));
decipher.setAuthTag(payload.subarray(-16));
const value = Buffer.concat([decipher.update(payload.subarray(0, -16)), decipher.final()]).toString('utf8');
const properties = fs.readFileSync(path.join(root, 'secrets.properties'), 'utf8').replace(/^\uFEFF/, '');
const expected = properties.split(/\r?\n/).find(line => line.startsWith('YANDEX_API_KEY=')).split('=')[1].trim();
if (!value || value !== expected) throw new Error('Bundled credential verification failed');
if (source.includes(expected)) throw new Error('Plaintext credential found in generated source');
console.log('PASS: bundled AES-GCM credential decrypts correctly; generated source has no plaintext key');
