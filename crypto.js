const PREFIX = 'SMC1:';
const ITER = 600000;
const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 32768) s += String.fromCharCode(...u.subarray(i, i + 32768)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(password, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
// معرّف الصورة ونوعها داخلين بالتحقق حتى ما يگدر أحد يبدلهن
const aad = (id, type) => new TextEncoder().encode(PREFIX + id + '|' + type);
async function encryptImage(bytes, type, id, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(id, type) }, key, bytes);
  return { type, salt: b64(salt), iv: b64(iv), data: b64(new Uint8Array(data)) };
}
async function decryptImage(rec, id, password) {
  const key = await deriveKey(password, unb64(rec.salt));
  const out = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(rec.iv), additionalData: aad(id, rec.type) }, key, unb64(rec.data));
  return new Blob([out], { type: rec.type });
}
const dbUrl = id => CONFIG.databaseURL.replace(/\/+$/, '') + '/items/' + id + '.json';
