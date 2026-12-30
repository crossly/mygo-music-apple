/**
 * Pure-JS Apple Music Plugin for Molly Music (HarmonyOS NEXT) & MyGo Music.
 * Zero external processes, zero npm runtime dependencies.
 *
 * Capabilities:
 * - ArkWeb / WebView sign-in (`host.webSignIn`) to capture `media-user-token` (+ manual fallback)
 * - Automatic Apple Music Web Developer Token extraction & caching
 * - Full Apple Music AMP API catalog, charts, search, albums, artists, playlists, stations, library CRUD
 * - Word-by-word TTML syllable karaoke lyrics + translations (+ LRCLIB fallback)
 * - 256 kbps AAC full-track playback via Widevine L3 CDM + ISO BMFF fMP4 CENC (AES-128-CTR) decryption
 *   accelerated by `host.crypto` (with pure-JS BigInt CRT RSA fallback) and persisted via `host.mediaCache`
 */

const AMP_API_BASE = 'https://amp-api.music.apple.com';
const MUSIC_WEB_BASE = 'https://music.apple.com';
const WEB_PLAYBACK_URL = 'https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback';
const WEB_LICENSE_URL = 'https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense';
const LRCLIB_API_URL = 'https://lrclib.net/api/get';

const DEFAULT_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';

const WIDEVINE_SYS_ID_HEX = 'edef8ba979d64acea3c827dcd51d21ed';
const WIDEVINE_SYS_ID_STR = 'edef8ba9-79d6-4ace-a3c8-27dcd51d21ed';
const PIFF_SENC_UUID_HEX = 'a2394f525a9b4f14a2446c427c648df4';

const STORAGE_DEV_TOKEN = 'am_dev_token_v1';
const STORAGE_SESSION = 'am_session_v1';
const STORAGE_WV_KEYS = 'am_wv_keys_v1';
const STORAGE_TRACK_CACHE = 'am_track_urls_v1';

const DEV_TOKEN_SAFETY_MS = 60 * 60 * 1000;
const MAX_WV_KEY_CACHE = 512;
const MAX_TRACK_URL_CACHE = 256;

// Built-in public Android Emulator Widevine L3 test device (.wvd v2, same public device used by apple-music-downloader / mygo-music-apple-music).
// Users can override this at any time via the `wvdBase64` plugin setting.
const DEFAULT_WVD_B64 =
  'V1ZEAgIDAASnMIIEowIBAAKCAQEAuNiE2MdG5+8Ogmk4Yr9KzYqmOEJyyaT8uMC0Fz4exXTLV3Z940jbvsggBRBKbcLSu6HnSFAi+D37NZknXqkurZPChJeBlaxtItAxlM4uC61vZroqTyj3O/3cpjZOrQgNK+1q5HK5KH/EYGsFojBsZCu1PsK130RhIxJBiw17DmlQdsPMflhTRlEJcAJIgvh1AV5ZBYA9frxzDsIZfCPya7btkjBrNy0X6d078pF3L4khJ/RC9b2G+xLMFZ7n7fIFfgBfQFLfgbh6BLgPddQCWlU5sTb7/fh5NTcx58p+PR6FXDmGxpd/LJ1BdYkTCFZ/v/M8EeJzGSGs/bKqWhcxuwIDAQABAoIBADHur0g94J4TmjhJQyWNph/K9ebZsFdfPbOMvrlOmxJc3/cS96O3kUDCn7+ubGSlDbcI38jNePzVBXCvnA56pjTWZuPZZ3RunRab5eDcJ10ZLzAxVu+GUe7/PyUZI3yjYad9nXPzt6fEh+BB2MY8zXLryayX/Xg/6PuH2XO+IwE7pOyRqgFxLEkOWWkGQybUadv5RFt2f4ySNT4LXi7ieiIhr2kDLiOZ5N4/qmRkfqt/737oaoVPGPBVIwmI4Sn6gHsQq5zVkireoBCNIUNoa+44qGdfiU5zhajMaghzeyB256t336SSZ1YVpbMSEpIFmtOs43G7aIYei2CgEn3tQ+0CgYEA6FD7dSgF3igz33xB6r7XT4ZpVcUVpMcufxnks+Ptvw1/HiJOfy3nNWPE8VgZ7wpyLHKU6YzqV2sFDur2NRnPNmWLoX/5xxHjF5P6EXdKwKxTYZMoLwqW2wiNUaKRdSmrKsD4LPIrPhj0lDpoq640Y8oPBFWfo1qplUrWIMfYSn0CgYEAy7ClCs3MeKDR1w1qiojEvdnyG81V0vDdWb846d4alLxWFSQACnbPZ2QrljkqFpDL67zxmlrtQRyHPpW7etF65wTyXQ/MUsGut+RFVk2ycTHQCJLmGzt7wr1/gJLEPqjrlUgMpfb0I9wUnMO+ooIe+TceisXJCWAoQ43+0Gmx6pcCgYBJ0hnlY39h1ZKOLHThvBy853AnUgYLo0NSHg8/XmkYsZg4IhyhaxuyKm7VZfJvs/kNyKcrA50fhCFKWT09KGNg3Kme+wSKzlNEFcB7tlVpnhisw88cC5heJ3yIeUkRWtlKL6Fs3tMA23s0cs755tQ89WMKNI8SoGeMygf6yKYhHQKBgGb/HIV5CQKaN2Fp/Eyu2eUyNrWOP+6ZMyR1iB7h20kIbvLjsE2aREgAo/WjVD/y2dqLQRQPFFdPSKgB6LozANWeb7tVCLl0DJgaCmGYijmouYwMU+TDUFJppfZqwGb63Z0vwI2PcWZMm/OlG1lrOKRGFeCQIJboE5QNUiMqvvdjAoGBANTTyaVkUrXbPEEz5qqZHMqgo4fJk1QgoIlvZ3GxTgKsqf7EjOfZuuJX8y1PyvY2rmT5k6iBAmRRsNeaFvDOXMKRyatJAWG0RgGoIhvx7I5IfZIUi7OSzoFG1/x5it+DX7WpaxExKpMuiHgXAwamshW0DD5qoq7ZO/Ktc1KQ+s0jCP4IARKeDQreBQgCEiCYegG/Wuy/yzrlsvJbxaQJ8WCU7AguuLtJ7m2JtuokFxj+sY/CBiKOAjCCAQoCggEBALjYhNjHRufvDoJpOGK/Ss2KpjhCcsmk/LjAtBc+HsV0y1d2feNI277IIAUQSm3C0ruh50hQIvg9+zWZJ16pLq2TwoSXgZWsbSLQMZTOLgutb2a6Kk8o9zv93KY2Tq0IDSvtauRyuSh/xGBrBaIwbGQrtT7Ctd9EYSMSQYsNew5pUHbDzH5YU0ZRCXACSIL4dQFeWQWAPX68cw7CGXwj8mu27ZIwazctF+ndO/KRdy+JISf0QvW9hvsSzBWe5+3yBX4AX0BS34G4egS4D3XUAlpVObE2+/34eTU3MefKfj0ehVw5hsaXfyydQXWJEwhWf7/zPBHicxkhrP2yqloXMbsCAwEAASj+4QFIAVKaAwgBEAAa8QIEa393fbEflR8sBPKpMnXw/m+y0GsMZB1q8wuofkzFyXM3bkO5+SyXjHEIxlmpMNxSHbuCl7ADM31ZoHCJPcUPB/s996bqwUZU2n2hWQeUWlSsZSdgq5DGJ5n5OljinsbaeJ/na/yLotmFe399M+7K2+Ae+UsJDRHgtEp7Q41xtDSzmVNYt4GTY6CYg/oUoUmURPyQQn6imz8EyUb4x48AapnXQ13Y7f1u3vhFwsEPL1UWWbAYDUBq0IU8UNQzWJjz0qAGtGsY3weCfLDjrWL+saXzByDke/N4G5a4Kmlxl6YD7xgJBPtASD3o3CxMw7hiIlhCRpVDMYRWgpDuIvyt4ZTD9lm8NXUfF8kAKsJdsv+D14ILS726s13Nl7Pm5DrQJy6zbXZEAzGu+vXlu4MLQ1pg9xuDkW15/+b0fR5a62NcutOmBH9cyiELlisB5a3OmjfjSskn54nNJoo7bUvDH4EXzBzY+u1LlSl9jZovYTAiIIrlcqjdbdkbcZlZ7CxUPiX5IGN5g8kSaxlT+oPqNquNEoACXUAI6I2R21bOuXBXkC60UatA0xZUBNrh0qHu6RlrgvT5laSszoDC1+Qj/2jpryrs0Gemf2c7fiP+uZMNrQyUX/eLT05exez/7e9YXfe7zIKAtyze79mi4GXzXmi+zPNn3v6U3YPYBuqPLTqzP83IGSBIn5C+ZAvU7JB04toQSaytsxEXcS/Gs3xYkQa05buMn8VidzvjBMeK7NSG9X2Uyr8piNMQjfglNa7g6dFPyJyP7cE0PqttCr9IDE1O6rCsHAIAS7O9YmWi9lErtyn/wsoRbI/3WU+AWGC+Bhxo7HmBAyQLFCcEJd0+m2LaUR4lBn06MY6RCW+Rdaam6hQqRxq3BQqxAggBEhAX/9+mQYUNWLlGIGmuM3LrGPiX7Z4GIo4CMIIBCgKCAQEAxtOSwXdlVx8vr0otqymMeSwPcBXO2hvJTQYorUW9juvBL9gaW0bXDFm19KyO8pgVet3p+MKHQOzj8pBFDK2IaSRADoUVdsmEbAivqC+yWTjgEqqUPYjzmldIKWjcQzrT9cQfjiGkLt2GHVgKnYr8HG+GXifSDsPqta/w2bUupaHJe8S9IwsjhzMjz7zHVLS+bQllsqsSPfkv8r0f7LbM9LSvBonKLGvySN05U+D/AG5E/u1FCwWqvaZK8VdGzhWIvouagBceUrCE5Ok/s8N0CCaIkAWnqfdCMw1CwXpQXeYkOGdedYsl/L53Knf4ZHA+v+OsdrY0JFnHRN606XjXHQIDAQABKP7hAUgBEoADWCwzW/MXzFhu0ZDR1l4HOwuxd+Wl5mQnruCexF6918EK1sQrZUX5S7H+soVfNs6Z6G/x7pLXoE0Q0f/FV5NQP/o/XaoKS1r3o5rcuxPzyOHfdHO3Tc26qbGCk5oVGmBYrh+79EPNRWtDPlpJV3IQV3r3NUKh0uzvFHy5YhnQgS4nU7C+bvDWpalJ+umTZOemoKxgyXUUxv4+77UgZ4mNov0JlBFQOm5J7rPN9kp4Z3MY9sx4wmoXKkyHruJpkS6LyxXmsBoViBCGW7zbDvMEd/BmeVrKl9j27ChHn6mh2tSmmzamUvCeODT+bnUMvqh4eASymZvBywE7C3Cwx3/sB7RsLrLF6JD7AtuK2S6cTQ5/rRwC8dTFYQE7CVq0GP3sh+C5xmUTKd8PD8vDr6ITj9T5b89i9+wT9Jc/5wlsLzjLXvYRBKIkSzzGpBcJTcvZdWrlc80YWAqvEab0f6a6WVDKhaJ/fwK+Ml83PcJ3IKiXLfo7Kcp6+ceDVVyy5mB2GiYKEGFwcGxpY2F0aW9uX25hbWUSEmNvbS5hbmRyb2lkLmNocm9tZRoqCgZvcmlnaW4SIEFGOTY3QUU2Q0M2NzFFNjM2OEI1NkNDRjU4ODE3MkM3Gk4KHnBhY2thZ2VfY2VydGlmaWNhdGVfaGFzaF9ieXRlcxIsOFAxc1cwRVBKY3NsdzdVelJzaVhMNjR3K081MEVkK1JCSUN0YXkxZzI0TT0aFgoMY29tcGFueV9uYW1lEgZHb29nbGUaIQoKbW9kZWxfbmFtZRITc2RrX2dwaG9uZTY0X3g4Nl82NBobChFhcmNoaXRlY3R1cmVfbmFtZRIGeDg2XzY0GhUKC2RldmljZV9uYW1lEgZlbXU2NHgaIwoMcHJvZHVjdF9uYW1lEhNzZGtfZ3Bob25lNjRfeDg2XzY0Gl4KCmJ1aWxkX2luZm8SUGdvb2dsZS9zZGtfZ3Bob25lNjRfeDg2XzY0L2VtdTY0eDoxMy9URTFBLjI0MDIxMy4wMDkvMTIzNDI5MTc6dXNlcmRlYnVnL2Rldi1rZXlzGh4KFHdpZGV2aW5lX2NkbV92ZXJzaW9uEgYxNy4wLjAaJAofb2VtX2NyeXB0b19zZWN1cml0eV9wYXRjaF9sZXZlbBIBMBpjChxvZW1fY3J5cHRvX2J1aWxkX2luZm9ybWF0aW9uEkNPRU1DcnlwdG8gTGV2ZWwzIENvZGUgRmViICAyIDIwMjMgMDU6Mzc6NDcgMjg5MjYgWDg2IDY0Yml0IEFQSXYxNy4xMhYIARABIAAoETAAQABIAFABWABgAWgB';

// ============================================================================
// 1. Host Utilities & Storage Helpers
// ============================================================================

function tr(text) {
  try {
    if (typeof host !== 'undefined' && host && typeof host.t === 'function') {
      return host.t(text);
    }
  } catch (_) {}
  return text;
}

function fail(code, message) {
  const err = new Error(message || code);
  err.code = code;
  return err;
}

function safeStr(val, maxLen = 1024) {
  if (val === null || val === undefined) return '';
  const s = String(val).replace(/\0/g, '').trim();
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

function storeGet(key) {
  try {
    if (typeof host !== 'undefined' && host && host.storage && typeof host.storage.get === 'function') {
      return host.storage.get(key);
    }
  } catch (_) {}
  return undefined;
}

function storeSet(key, val) {
  try {
    if (typeof host !== 'undefined' && host && host.storage && typeof host.storage.set === 'function') {
      if (val === null || val === undefined) {
        if (typeof host.storage.remove === 'function') host.storage.remove(key);
        else host.storage.set(key, undefined);
      } else {
        host.storage.set(key, val);
      }
    }
  } catch (_) {}
}

function readSetting(key) {
  try {
    if (typeof host !== 'undefined' && host && typeof host.setting === 'function') {
      const v = host.setting(key);
      return v === null || v === undefined ? '' : String(v);
    }
  } catch (_) {}
  return '';
}

function hostLanguage() {
  try {
    if (typeof host !== 'undefined' && host && typeof host.language === 'function') {
      const l = String(host.language() || '').toLowerCase();
      if (l.startsWith('zh')) return 'zh-Hans-CN';
      if (l.startsWith('ja')) return 'ja-JP';
      if (l.startsWith('ko')) return 'ko-KR';
    }
  } catch (_) {}
  return 'en-US';
}

function logInfo(msg) {
  try {
    if (typeof host !== 'undefined' && host && typeof host.log === 'function') host.log('info', msg);
  } catch (_) {}
}

function logWarn(msg) {
  try {
    if (typeof host !== 'undefined' && host && typeof host.log === 'function') host.log('warn', msg);
  } catch (_) {}
}

// ============================================================================
// 2. Binary, Base64, Hex & Pure-JS Crypto (with Native `host.crypto` Fast Path)
// ============================================================================

const B64_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_DEC = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHA.length; i++) B64_DEC[B64_ALPHA.charCodeAt(i)] = i;

function bytesToBase64(bytes) {
  const out = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const has2 = i + 2 < bytes.length;
    const b2 = has2 ? bytes[i + 2] : 0;
    const t = (b0 << 16) | (b1 << 8) | b2;
    out.push(
      B64_ALPHA[(t >> 18) & 63],
      B64_ALPHA[(t >> 12) & 63],
      has1 ? B64_ALPHA[(t >> 6) & 63] : '=',
      has2 ? B64_ALPHA[t & 63] : '='
    );
  }
  return out.join('');
}

function base64ToBytes(str) {
  const clean = String(str || '')
    .trim()
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .replace(/[\r\n\t ]+/g, '');
  if (!clean) return new Uint8Array(0);
  const pad = clean.length % 4 === 0 ? 0 : 4 - (clean.length % 4);
  const padded = clean + '='.repeat(pad);
  const out = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = B64_DEC[padded.charCodeAt(i)] & 63;
    const c1 = B64_DEC[padded.charCodeAt(i + 1)] & 63;
    const ch2 = padded[i + 2];
    const ch3 = padded[i + 3];
    const c2 = ch2 === '=' ? 0 : B64_DEC[padded.charCodeAt(i + 2)] & 63;
    const c3 = ch3 === '=' ? 0 : B64_DEC[padded.charCodeAt(i + 3)] & 63;
    const t = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out.push((t >> 16) & 255);
    if (ch2 !== '=') out.push((t >> 8) & 255);
    if (ch3 !== '=') out.push(t & 255);
  }
  return new Uint8Array(out);
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  }
  return s;
}

function hexToBytes(hex) {
  const clean = String(hex || '').replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function utf8Bytes(str) {
  return new TextEncoder().encode(String(str || ''));
}

function concatBytes(...arrs) {
  let total = 0;
  for (const a of arrs) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function constantTimeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  if (typeof crypto !== 'undefined' && crypto && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(out);
    return out;
  }
  for (let i = 0; i < n; i++) {
    out[i] = Math.floor(Math.random() * 256) & 0xff;
  }
  return out;
}

// --- SHA-1 (FIPS 180-4) ---
function sha1Pure(data) {
  const len = data.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((55 - (len % 64)) + 64) % 64;
  const total = len + 1 + padLen + 8;
  const buf = new Uint8Array(total);
  buf.set(data, 0);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, bitLenHi, false);
  dv.setUint32(total - 4, bitLenLo, false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);

  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 80; i++) {
      const t = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = ((t << 1) | (t >>> 31)) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = ((((a << 5) | (a >>> 27)) >>> 0) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  return out;
}

function sha1(data) {
  if (typeof host !== 'undefined' && host && host.crypto && typeof host.crypto.sha1 === 'function') {
    try { return host.crypto.sha1(data); } catch (_) {}
  }
  return sha1Pure(data);
}

// --- SHA-256 (FIPS 180-4) ---
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function sha256Pure(data) {
  const len = data.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((55 - (len % 64)) + 64) % 64;
  const total = len + 1 + padLen + 8;
  const buf = new Uint8Array(total);
  buf.set(data, 0);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, bitLenHi, false);
  dv.setUint32(total - 4, bitLenLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = (((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false); odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false); odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

function hmacSha256(key, data) {
  if (typeof host !== 'undefined' && host && host.crypto && typeof host.crypto.hmacSha256 === 'function') {
    try { return host.crypto.hmacSha256(key, data); } catch (_) {}
  }
  let k = key.length > 64 ? sha256Pure(key) : key;
  const ipad = new Uint8Array(64 + data.length);
  const opad = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    const kb = i < k.length ? k[i] : 0;
    ipad[i] = kb ^ 0x36;
    opad[i] = kb ^ 0x5c;
  }
  ipad.set(data, 64);
  opad.set(sha256Pure(ipad), 64);
  return sha256Pure(opad);
}

// --- Fast T-Table AES-128 (Encryption for CTR/CMAC + Decryption for CBC) ---
const AES_SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]);
const AES_INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) AES_INV_SBOX[AES_SBOX[i]] = i;

const AES_T0 = new Uint32Array(256);
const AES_T1 = new Uint32Array(256);
const AES_T2 = new Uint32Array(256);
const AES_T3 = new Uint32Array(256);
(function initAesTables() {
  for (let i = 0; i < 256; i++) {
    const s = AES_SBOX[i];
    const s2 = ((s << 1) ^ (s & 0x80 ? 0x1b : 0)) & 0xff;
    const s3 = s2 ^ s;
    const t0 = ((s2 << 24) | (s << 16) | (s << 8) | s3) >>> 0;
    AES_T0[i] = t0;
    AES_T1[i] = ((t0 >>> 8) | (t0 << 24)) >>> 0;
    AES_T2[i] = ((t0 >>> 16) | (t0 << 16)) >>> 0;
    AES_T3[i] = ((t0 >>> 24) | (t0 << 8)) >>> 0;
  }
})();

const AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function aes128ExpandKey(key) {
  if (!key || key.length !== 16) throw new Error('AES-128 key must be 16 bytes');
  const rk = new Uint32Array(44);
  for (let i = 0; i < 4; i++) {
    rk[i] = ((key[i * 4] << 24) | (key[i * 4 + 1] << 16) | (key[i * 4 + 2] << 8) | key[i * 4 + 3]) >>> 0;
  }
  for (let i = 4; i < 44; i++) {
    let t = rk[i - 1];
    if ((i & 3) === 0) {
      t = (
        (AES_SBOX[(t >>> 16) & 0xff] << 24) |
        (AES_SBOX[(t >>> 8) & 0xff] << 16) |
        (AES_SBOX[t & 0xff] << 8) |
        AES_SBOX[(t >>> 24) & 0xff]
      ) >>> 0;
      t = (t ^ (AES_RCON[(i >> 2) - 1] << 24)) >>> 0;
    }
    rk[i] = (rk[i - 4] ^ t) >>> 0;
  }
  return rk;
}

function aes128EncryptBlock(rk, inp, inOff, out, outOff) {
  let s0 = (((inp[inOff] << 24) | (inp[inOff + 1] << 16) | (inp[inOff + 2] << 8) | inp[inOff + 3]) ^ rk[0]) >>> 0;
  let s1 = (((inp[inOff + 4] << 24) | (inp[inOff + 5] << 16) | (inp[inOff + 6] << 8) | inp[inOff + 7]) ^ rk[1]) >>> 0;
  let s2 = (((inp[inOff + 8] << 24) | (inp[inOff + 9] << 16) | (inp[inOff + 10] << 8) | inp[inOff + 11]) ^ rk[2]) >>> 0;
  let s3 = (((inp[inOff + 12] << 24) | (inp[inOff + 13] << 16) | (inp[inOff + 14] << 8) | inp[inOff + 15]) ^ rk[3]) >>> 0;

  let t0, t1, t2, t3;
  for (let r = 4; r < 40; r += 4) {
    t0 = (AES_T0[s0 >>> 24] ^ AES_T1[(s1 >>> 16) & 0xff] ^ AES_T2[(s2 >>> 8) & 0xff] ^ AES_T3[s3 & 0xff] ^ rk[r]) >>> 0;
    t1 = (AES_T0[s1 >>> 24] ^ AES_T1[(s2 >>> 16) & 0xff] ^ AES_T2[(s3 >>> 8) & 0xff] ^ AES_T3[s0 & 0xff] ^ rk[r + 1]) >>> 0;
    t2 = (AES_T0[s2 >>> 24] ^ AES_T1[(s3 >>> 16) & 0xff] ^ AES_T2[(s0 >>> 8) & 0xff] ^ AES_T3[s1 & 0xff] ^ rk[r + 2]) >>> 0;
    t3 = (AES_T0[s3 >>> 24] ^ AES_T1[(s0 >>> 16) & 0xff] ^ AES_T2[(s1 >>> 8) & 0xff] ^ AES_T3[s2 & 0xff] ^ rk[r + 3]) >>> 0;
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;
  }

  t0 = (((AES_SBOX[s0 >>> 24] << 24) | (AES_SBOX[(s1 >>> 16) & 0xff] << 16) | (AES_SBOX[(s2 >>> 8) & 0xff] << 8) | AES_SBOX[s3 & 0xff]) ^ rk[40]) >>> 0;
  t1 = (((AES_SBOX[s1 >>> 24] << 24) | (AES_SBOX[(s2 >>> 16) & 0xff] << 16) | (AES_SBOX[(s3 >>> 8) & 0xff] << 8) | AES_SBOX[s0 & 0xff]) ^ rk[41]) >>> 0;
  t2 = (((AES_SBOX[s2 >>> 24] << 24) | (AES_SBOX[(s3 >>> 16) & 0xff] << 16) | (AES_SBOX[(s0 >>> 8) & 0xff] << 8) | AES_SBOX[s1 & 0xff]) ^ rk[42]) >>> 0;
  t3 = (((AES_SBOX[s3 >>> 24] << 24) | (AES_SBOX[(s0 >>> 16) & 0xff] << 16) | (AES_SBOX[(s1 >>> 8) & 0xff] << 8) | AES_SBOX[s2 & 0xff]) ^ rk[43]) >>> 0;

  out[outOff] = (t0 >>> 24) & 0xff; out[outOff + 1] = (t0 >>> 16) & 0xff; out[outOff + 2] = (t0 >>> 8) & 0xff; out[outOff + 3] = t0 & 0xff;
  out[outOff + 4] = (t1 >>> 24) & 0xff; out[outOff + 5] = (t1 >>> 16) & 0xff; out[outOff + 6] = (t1 >>> 8) & 0xff; out[outOff + 7] = t1 & 0xff;
  out[outOff + 8] = (t2 >>> 24) & 0xff; out[outOff + 9] = (t2 >>> 16) & 0xff; out[outOff + 10] = (t2 >>> 8) & 0xff; out[outOff + 11] = t2 & 0xff;
  out[outOff + 12] = (t3 >>> 24) & 0xff; out[outOff + 13] = (t3 >>> 16) & 0xff; out[outOff + 14] = (t3 >>> 8) & 0xff; out[outOff + 15] = t3 & 0xff;
}

function gfMul(a, b) {
  let p = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    const hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= 0x1b;
    bb >>= 1;
  }
  return p;
}

function aes128DecryptBlockPure(rk, inp, inOff, out, outOff) {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    const word = rk[40 + (i >> 2)];
    s[i] = inp[inOff + i] ^ ((word >>> (24 - (i & 3) * 8)) & 0xff);
  }
  for (let round = 9; round >= 0; round--) {
    // InvShiftRows
    let t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
    // InvSubBytes + AddRoundKey
    const rkBase = round * 4;
    for (let i = 0; i < 16; i++) {
      const word = rk[rkBase + (i >> 2)];
      s[i] = AES_INV_SBOX[s[i]] ^ ((word >>> (24 - (i & 3) * 8)) & 0xff);
    }
    // InvMixColumns (rounds 9..1)
    if (round > 0) {
      for (let col = 0; col < 4; col++) {
        const idx = col * 4;
        const a0 = s[idx], a1 = s[idx + 1], a2 = s[idx + 2], a3 = s[idx + 3];
        s[idx] = gfMul(a0, 14) ^ gfMul(a1, 11) ^ gfMul(a2, 13) ^ gfMul(a3, 9);
        s[idx + 1] = gfMul(a0, 9) ^ gfMul(a1, 14) ^ gfMul(a2, 11) ^ gfMul(a3, 13);
        s[idx + 2] = gfMul(a0, 13) ^ gfMul(a1, 9) ^ gfMul(a2, 14) ^ gfMul(a3, 11);
        s[idx + 3] = gfMul(a0, 11) ^ gfMul(a1, 13) ^ gfMul(a2, 9) ^ gfMul(a3, 14);
      }
    }
  }
  out.set(s, outOff);
}

function aes128CbcDecryptPkcs7(key, iv, data) {
  if (typeof host !== 'undefined' && host && host.crypto && typeof host.crypto.aesCbcDecrypt === 'function') {
    try { return host.crypto.aesCbcDecrypt(key, iv, data, true); } catch (_) {}
  }
  if (iv.length !== 16 || data.length === 0 || (data.length & 15) !== 0) {
    throw new Error('AES-CBC: invalid IV or ciphertext length');
  }
  const rk = aes128ExpandKey(key);
  const out = new Uint8Array(data.length);
  const prev = new Uint8Array(16);
  prev.set(iv, 0);
  const blk = new Uint8Array(16);
  for (let off = 0; off < data.length; off += 16) {
    aes128DecryptBlockPure(rk, data, off, blk, 0);
    for (let i = 0; i < 16; i++) out[off + i] = blk[i] ^ prev[i];
    prev.set(data.subarray(off, off + 16), 0);
  }
  const pad = out[out.length - 1];
  if (pad === 0 || pad > 16 || pad > out.length) {
    throw new Error('AES-CBC: invalid PKCS#7 padding');
  }
  for (let i = out.length - pad; i < out.length; i++) {
    if (out[i] !== pad) throw new Error('AES-CBC: invalid PKCS#7 padding');
  }
  return out.subarray(0, out.length - pad);
}

function aes128Cmac(key, message) {
  const rk = aes128ExpandKey(key);
  const zero = new Uint8Array(16);
  const l = new Uint8Array(16);
  aes128EncryptBlock(rk, zero, 0, l, 0);
  const shiftLeft = (b) => {
    const o = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      o[i] = ((b[i] << 1) | (i < 15 ? (b[i + 1] >>> 7) : 0)) & 0xff;
    }
    if (b[0] & 0x80) o[15] ^= 0x87;
    return o;
  };
  const k1 = shiftLeft(l);
  const k2 = shiftLeft(k1);
  const n = Math.max(1, Math.ceil(message.length / 16));
  const complete = message.length > 0 && (message.length % 16) === 0;
  const last = new Uint8Array(16);
  const lastStart = (n - 1) * 16;
  const lastLen = message.length - lastStart;
  for (let i = 0; i < lastLen; i++) last[i] = message[lastStart + i];
  if (complete) {
    for (let i = 0; i < 16; i++) last[i] ^= k1[i];
  } else {
    last[lastLen] = 0x80;
    for (let i = 0; i < 16; i++) last[i] ^= k2[i];
  }
  const x = new Uint8Array(16);
  for (let b = 0; b < n - 1; b++) {
    const off = b * 16;
    for (let i = 0; i < 16; i++) x[i] ^= message[off + i];
    aes128EncryptBlock(rk, x, 0, x, 0);
  }
  for (let i = 0; i < 16; i++) x[i] ^= last[i];
  aes128EncryptBlock(rk, x, 0, x, 0);
  return x;
}

// Fast in-place AES-128-CTR stream XOR (CENC counter mode)
const _ctrScratch = new Uint8Array(16);
const _ksScratch = new Uint8Array(16);

function aes128CtrXor(rk, counter16, buf, offset, length, keystreamPos) {
  let pos = keystreamPos;
  let i = 0;
  while (i < length) {
    const blkIdx = pos & 15;
    if (blkIdx === 0) {
      aes128EncryptBlock(rk, counter16, 0, _ksScratch, 0);
      // Increment 128-bit big-endian counter
      for (let c = 15; c >= 0; c--) {
        const next = (counter16[c] + 1) & 0xff;
        counter16[c] = next;
        if (next !== 0) break;
      }
    }
    const take = Math.min(16 - blkIdx, length - i);
    for (let j = 0; j < take; j++) {
      buf[offset + i + j] ^= _ksScratch[blkIdx + j];
    }
    i += take;
    pos += take;
  }
  return pos;
}

// --- Pure-JS ASN.1 DER RSA Private Key + BigInt CRT (Fallback when host.crypto RSA absent) ---
function readDerElement(buf, pos) {
  if (pos + 2 > buf.length) throw new Error('DER truncated');
  const tag = buf[pos];
  let len = buf[pos + 1];
  let hdrLen = 2;
  if (len & 0x80) {
    const count = len & 0x7f;
    if (count === 0 || count > 4 || pos + 2 + count > buf.length) throw new Error('Invalid DER length');
    len = 0;
    for (let i = 0; i < count; i++) len = (len << 8) | buf[pos + 2 + i];
    hdrLen = 2 + count;
  }
  const start = pos + hdrLen;
  const end = start + len;
  if (end > buf.length) throw new Error('DER element out of bounds');
  return { tag, start, end, bytes: buf.subarray(start, end) };
}

function bytesToBigInt(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function bigIntToFixedBytes(v, len) {
  const out = new Uint8Array(len);
  let x = v;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function modPow(base, exp, mod) {
  let res = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    e >>= 1n;
    if (e > 0n) b = (b * b) % mod;
  }
  return res;
}

function parseRsaPrivateKeyDer(der) {
  const outer = readDerElement(der, 0);
  if (outer.tag !== 0x30) throw new Error('RSA key must be DER SEQUENCE');
  const ver = readDerElement(der, outer.start);
  const second = readDerElement(der, ver.end);
  let pkcs1 = der;
  if (second.tag === 0x30) {
    // PKCS#8 PrivateKeyInfo -> unwrap OCTET STRING
    const oct = readDerElement(der, second.end);
    if (oct.tag !== 0x04) throw new Error('PKCS#8 missing privateKey OCTET STRING');
    pkcs1 = oct.bytes;
  }
  const seq = readDerElement(pkcs1, 0);
  const ints = [];
  let p = seq.start;
  while (p < seq.end && ints.length < 9) {
    const el = readDerElement(pkcs1, p);
    if (el.tag !== 0x02) throw new Error('Expected DER INTEGER in RSAPrivateKey');
    ints.push(bytesToBigInt(el.bytes));
    p = el.end;
  }
  if (ints.length < 9) throw new Error('Incomplete RSAPrivateKey');
  const n = ints[1];
  const nBits = n.toString(2).length;
  return {
    n,
    d: ints[3],
    p: ints[4],
    q: ints[5],
    dp: ints[6],
    dq: ints[7],
    qInv: ints[8],
    kBytes: Math.ceil(nBits / 8),
    nBits
  };
}

function rsaPrivateOpCrt(keyObj, c) {
  const m1 = modPow(c % keyObj.p, keyObj.dp, keyObj.p);
  const m2 = modPow(c % keyObj.q, keyObj.dq, keyObj.q);
  let diff = (m1 - m2) % keyObj.p;
  if (diff < 0n) diff += keyObj.p;
  const h = (keyObj.qInv * diff) % keyObj.p;
  return m2 + h * keyObj.q;
}

function mgf1Sha1(seed, maskLen) {
  const out = new Uint8Array(maskLen);
  const input = new Uint8Array(seed.length + 4);
  input.set(seed, 0);
  let off = 0;
  let counter = 0;
  while (off < maskLen) {
    input[seed.length] = (counter >>> 24) & 0xff;
    input[seed.length + 1] = (counter >>> 16) & 0xff;
    input[seed.length + 2] = (counter >>> 8) & 0xff;
    input[seed.length + 3] = counter & 0xff;
    const h = sha1(input);
    const take = Math.min(h.length, maskLen - off);
    out.set(h.subarray(0, take), off);
    off += take;
    counter++;
  }
  return out;
}

function rsaPssSignSha1(keyDer, keyObj, data, saltLen = 20) {
  if (typeof host !== 'undefined' && host && host.crypto && typeof host.crypto.rsaPssSignSha1 === 'function') {
    try { return host.crypto.rsaPssSignSha1(keyDer, data, saltLen); } catch (_) {}
  }
  const emBits = keyObj.nBits - 1;
  const emLen = Math.ceil(emBits / 8);
  const mHash = sha1(data);
  const hLen = 20;
  const salt = randomBytes(saltLen);
  const mPrime = new Uint8Array(8 + hLen + saltLen);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + hLen);
  const H = sha1(mPrime);

  const dbLen = emLen - hLen - 1;
  const db = new Uint8Array(dbLen);
  db[dbLen - saltLen - 1] = 0x01;
  db.set(salt, dbLen - saltLen);
  const dbMask = mgf1Sha1(H, dbLen);
  for (let i = 0; i < dbLen; i++) db[i] ^= dbMask[i];
  const topUnused = 8 * emLen - emBits;
  if (topUnused > 0) db[0] &= (0xff >>> topUnused);

  const em = new Uint8Array(emLen);
  em.set(db, 0);
  em.set(H, dbLen);
  em[emLen - 1] = 0xbc;

  const s = rsaPrivateOpCrt(keyObj, bytesToBigInt(em));
  return bigIntToFixedBytes(s, keyObj.kBytes);
}

function rsaOaepDecryptSha1(keyDer, keyObj, ciphertext) {
  if (typeof host !== 'undefined' && host && host.crypto && typeof host.crypto.rsaOaepDecryptSha1 === 'function') {
    try { return host.crypto.rsaOaepDecryptSha1(keyDer, ciphertext); } catch (_) {}
  }
  const k = keyObj.kBytes;
  const hLen = 20;
  const m = rsaPrivateOpCrt(keyObj, bytesToBigInt(ciphertext));
  const em = bigIntToFixedBytes(m, k);
  if (em[0] !== 0x00) throw new Error('RSA-OAEP decrypt failed');
  const maskedSeed = em.subarray(1, 1 + hLen);
  const maskedDB = em.subarray(1 + hLen);
  const seedMask = mgf1Sha1(maskedDB, hLen);
  const seed = new Uint8Array(hLen);
  for (let i = 0; i < hLen; i++) seed[i] = maskedSeed[i] ^ seedMask[i];
  const dbMask = mgf1Sha1(seed, maskedDB.length);
  const db = new Uint8Array(maskedDB.length);
  for (let i = 0; i < maskedDB.length; i++) db[i] = maskedDB[i] ^ dbMask[i];

  const lHash = sha1(new Uint8Array(0));
  if (!constantTimeEqual(db.subarray(0, hLen), lHash)) {
    throw new Error('RSA-OAEP lHash mismatch');
  }
  let idx = hLen;
  while (idx < db.length && db[idx] === 0x00) idx++;
  if (idx >= db.length || db[idx] !== 0x01) {
    throw new Error('RSA-OAEP separator not found');
  }
  return db.subarray(idx + 1);
}

// ============================================================================
// 3. Minimal Protobuf Wire Codec & Widevine L3 CDM
// ============================================================================

function appendVarint(out, val) {
  let v = typeof val === 'bigint' ? val : BigInt(val >>> 0);
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
}

function encodeProto(fields) {
  const out = [];
  for (const [num, val] of fields) {
    if (typeof val === 'number' || typeof val === 'bigint') {
      appendVarint(out, (BigInt(num) << 3n));
      appendVarint(out, val);
    } else if (val instanceof Uint8Array) {
      appendVarint(out, (BigInt(num) << 3n) | 2n);
      appendVarint(out, val.length);
      for (let i = 0; i < val.length; i++) out.push(val[i]);
    } else if (typeof val === 'string') {
      const b = utf8Bytes(val);
      appendVarint(out, (BigInt(num) << 3n) | 2n);
      appendVarint(out, b.length);
      for (let i = 0; i < b.length; i++) out.push(b[i]);
    } else {
      throw new Error('Unsupported protobuf field value');
    }
  }
  return new Uint8Array(out);
}

function readVarint(buf, pos) {
  let res = 0n;
  let shift = 0n;
  let at = pos;
  while (at < buf.length) {
    const b = buf[at++];
    res |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { val: res, next: at };
    shift += 7n;
    if (shift > 64n) throw new Error('Protobuf varint overflow');
  }
  throw new Error('Protobuf truncated varint');
}

function decodeProto(buf) {
  const map = new Map();
  let at = 0;
  while (at < buf.length) {
    const tagR = readVarint(buf, at);
    at = tagR.next;
    const num = Number(tagR.val >> 3n);
    const wire = Number(tagR.val & 7n);
    if (num <= 0) throw new Error('Protobuf invalid field number');
    let entry;
    if (wire === 0) {
      const vR = readVarint(buf, at);
      at = vR.next;
      entry = { isNum: true, num: Number(vR.val) };
    } else if (wire === 1) {
      if (at + 8 > buf.length) throw new Error('Protobuf truncated 64-bit');
      entry = { isNum: false, bytes: buf.subarray(at, at + 8) };
      at += 8;
    } else if (wire === 2) {
      const lenR = readVarint(buf, at);
      at = lenR.next;
      const len = Number(lenR.val);
      if (at + len > buf.length) throw new Error('Protobuf truncated bytes');
      entry = { isNum: false, bytes: buf.subarray(at, at + len) };
      at += len;
    } else if (wire === 5) {
      if (at + 4 > buf.length) throw new Error('Protobuf truncated 32-bit');
      entry = { isNum: false, bytes: buf.subarray(at, at + 4) };
      at += 4;
    } else {
      throw new Error('Protobuf unknown wire type');
    }
    if (!map.has(num)) map.set(num, []);
    map.get(num).push(entry);
  }
  return {
    num(n) {
      const arr = map.get(n);
      return arr && arr.length > 0 && arr[0].isNum ? arr[0].num : undefined;
    },
    bytes(n) {
      const arr = map.get(n);
      return arr && arr.length > 0 && !arr[0].isNum ? arr[0].bytes : undefined;
    },
    allBytes(n) {
      const arr = map.get(n) || [];
      return arr.filter((x) => !x.isNum).map((x) => x.bytes);
    }
  };
}

let _cachedWvdRaw = '';
let _cachedWvdDevice = null;

function parseWvdV2(raw) {
  if (!raw || raw.length < 11 || raw[0] !== 0x57 || raw[1] !== 0x56 || raw[2] !== 0x44 || raw[3] !== 2) {
    throw new Error('Invalid Widevine WVD v2 device blob');
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let at = 7;
  const keyLen = dv.getUint16(at, false);
  at += 2;
  if (keyLen === 0 || at + keyLen + 2 > raw.length) throw new Error('Corrupt WVD private key length');
  const keyDer = raw.slice(at, at + keyLen);
  at += keyLen;
  const idLen = dv.getUint16(at, false);
  at += 2;
  if (idLen === 0 || at + idLen > raw.length) throw new Error('Corrupt WVD clientId length');
  const clientId = raw.slice(at, at + idLen);
  const keyObj = parseRsaPrivateKeyDer(keyDer);
  return { keyDer, keyObj, clientId };
}

function getWidevineDevice() {
  const custom = safeStr(readSetting('wvdBase64'), 32768);
  const b64 = custom || DEFAULT_WVD_B64;
  if (_cachedWvdDevice && _cachedWvdRaw === b64) return _cachedWvdDevice;
  const dev = parseWvdV2(base64ToBytes(b64));
  _cachedWvdRaw = b64;
  _cachedWvdDevice = dev;
  return dev;
}

function extractWidevineKid16(raw) {
  if (!(raw instanceof Uint8Array) || raw.length === 0) {
    throw new Error('Invalid Widevine KID');
  }
  if (raw.length === 16) return raw;
  // Handle full ISO BMFF pssh box (e.g., 56-byte Apple PSSH with trailing protection_scheme field)
  if (raw.length >= 32 && readFourCC(raw, 4) === 'pssh') {
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const version = raw[8];
    let pos = 28; // size(4) + 'pssh'(4) + version/flags(4) + systemId(16)
    let v1Kid = null;
    if (version >= 1 && pos + 4 <= raw.length) {
      const kidCount = dv.getUint32(pos, false);
      pos += 4;
      if (kidCount > 0 && pos + 16 <= raw.length) {
        v1Kid = raw.subarray(pos, pos + 16);
      }
      pos += kidCount * 16;
    }
    if (pos + 4 <= raw.length) {
      const dataSize = dv.getUint32(pos, false);
      pos += 4;
      if (dataSize > 0 && pos + dataSize <= raw.length) {
        try {
          const parsed = decodeProto(raw.subarray(pos, pos + dataSize));
          const keyId = parsed.bytes(2);
          if (keyId && keyId.length === 16) return keyId;
        } catch (_) {}
      }
    }
    if (v1Kid) return v1Kid;
  }
  // Handle raw WidevinePsshData protobuf without outer pssh box header
  try {
    const parsed = decodeProto(raw);
    const keyId = parsed.bytes(2);
    if (keyId && keyId.length === 16) return keyId;
  } catch (_) {}
  return raw.length > 16 ? raw.subarray(raw.length - 16) : raw;
}

function createWidevineSession(kidBytes, deviceOverride) {
  const dev = deviceOverride || getWidevineDevice();
  const kid = extractWidevineKid16(kidBytes);
  const psshData = encodeProto([
    [1, 1], // algorithm = AESCTR (1)
    [2, kid]
  ]);

  const nowMs = BigInt(Date.now());
  const reqId = new Uint8Array(16);
  reqId.set(randomBytes(4), 0);
  const rdv = new DataView(reqId.buffer);
  rdv.setBigUint64(8, nowMs, true);

  const wvPssh = encodeProto([
    [1, psshData],
    [2, 1], // LicenseType.STREAMING
    [3, bytesToHex(reqId).toUpperCase()]
  ]);
  const contentId = encodeProto([[1, wvPssh]]);
  const nonce = (Math.floor(Math.random() * 0x7fffffff) >>> 0);
  const request = encodeProto([
    [1, dev.clientId],
    [2, contentId],
    [3, 1], // NEW
    [4, Math.floor(Date.now() / 1000)],
    [6, 21], // VERSION_2_1
    [7, nonce]
  ]);
  const signature = rsaPssSignSha1(dev.keyDer, dev.keyObj, request, 20);
  const challenge = encodeProto([
    [1, 1], // LICENSE_REQUEST
    [2, request],
    [3, signature]
  ]);
  return { challenge, request, device: dev };
}

function deriveWidevineKeys(sessionKey, request) {
  const encLabel = utf8Bytes('ENCRYPTION\0');
  const encCtx = new Uint8Array(1 + encLabel.length + request.length + 4);
  encCtx[0] = 1;
  encCtx.set(encLabel, 1);
  encCtx.set(request, 1 + encLabel.length);
  new DataView(encCtx.buffer).setUint32(encCtx.length - 4, 128, false);
  const encKey = aes128Cmac(sessionKey, encCtx);

  const authLabel = utf8Bytes('AUTHENTICATION\0');
  const authCtx = new Uint8Array(1 + authLabel.length + request.length + 4);
  authCtx[0] = 1;
  authCtx.set(authLabel, 1);
  authCtx.set(request, 1 + authLabel.length);
  new DataView(authCtx.buffer).setUint32(authCtx.length - 4, 512, false);
  const a1 = aes128Cmac(sessionKey, authCtx);
  authCtx[0] = 2;
  const a2 = aes128Cmac(sessionKey, authCtx);
  const authKey = concatBytes(a1, a2);
  return { encKey, authKey };
}

function parseWidevineLicense(session, licenseBytes) {
  const msg = decodeProto(licenseBytes);
  if (msg.num(1) !== 2) throw new Error('Widevine response is not a LICENSE message');
  const body = msg.bytes(2);
  const signature = msg.bytes(3);
  const sessionKeyCipher = msg.bytes(4);
  if (!body || !sessionKeyCipher || !signature || signature.length === 0) {
    throw new Error('Widevine license missing required fields');
  }
  const sessionKey = rsaOaepDecryptSha1(session.device.keyDer, session.device.keyObj, sessionKeyCipher);
  if (sessionKey.length !== 16) {
    throw new Error(`Unexpected Widevine session key length: ${sessionKey.length}`);
  }
  const { encKey, authKey } = deriveWidevineKeys(sessionKey, session.request);
  const expectedMac = hmacSha256(authKey, body);
  if (!constantTimeEqual(signature, expectedMac)) {
    throw new Error('Widevine license HMAC verification failed');
  }

  const lic = decodeProto(body);
  const keys = [];
  for (const rawKey of lic.allBytes(3)) {
    const k = decodeProto(rawKey);
    const kid = k.bytes(1) || new Uint8Array(0);
    const type = k.num(4) || 0;
    const iv = k.bytes(2);
    const enc = k.bytes(3);
    let clearKey = new Uint8Array(0);
    if (iv && enc && iv.length === 16 && enc.length > 0) {
      clearKey = aes128CbcDecryptPkcs7(encKey, iv, enc);
    }
    keys.push({ kid, type, key: clearKey });
  }
  return keys;
}

// ============================================================================
// 4. Pure-JS ISO BMFF / fMP4 CENC (AES-128-CTR) Decrypter & Box Rewriter
// ============================================================================

function readFourCC(buf, off) {
  return String.fromCharCode(buf[off], buf[off + 1], buf[off + 2], buf[off + 3]);
}

function writeFourCC(buf, off, str) {
  buf[off] = str.charCodeAt(0) & 0xff;
  buf[off + 1] = str.charCodeAt(1) & 0xff;
  buf[off + 2] = str.charCodeAt(2) & 0xff;
  buf[off + 3] = str.charCodeAt(3) & 0xff;
}

function readBoxHeader(buf, pos, end) {
  if (pos + 8 > end) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let size = dv.getUint32(pos, false);
  const type = readFourCC(buf, pos + 4);
  let hdrSize = 8;
  if (size === 1) {
    if (pos + 16 > end) return null;
    size = Number(dv.getBigUint64(pos + 8, false));
    hdrSize = 16;
  } else if (size === 0) {
    size = end - pos;
  }
  if (size < hdrSize || pos + size > end) return null;
  return { type, start: pos, dataStart: pos + hdrSize, end: pos + size, size, hdrSize };
}

function iterBoxes(buf, start, end) {
  const boxes = [];
  let pos = start;
  while (pos + 8 <= end) {
    const b = readBoxHeader(buf, pos, end);
    if (!b) break;
    boxes.push(b);
    pos = b.end;
  }
  return boxes;
}

function wrapBox(type, payloadChunks) {
  let payloadLen = 0;
  for (const c of payloadChunks) payloadLen += c.length;
  const out = new Uint8Array(8 + payloadLen);
  new DataView(out.buffer).setUint32(0, out.length, false);
  writeFourCC(out, 4, type);
  let off = 8;
  for (const c of payloadChunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function inspectAndCleanStsdEntry(buf, entryBox, encInfo) {
  // AudioSampleEntry header is 28 bytes after the 8-byte box header (total 36 bytes)
  const fixedHeaderEnd = entryBox.dataStart + 28;
  if (fixedHeaderEnd > entryBox.end) {
    return buf.slice(entryBox.start, entryBox.end);
  }
  let outType = entryBox.type;
  const children = iterBoxes(buf, fixedHeaderEnd, entryBox.end);
  const kept = [];
  for (const child of children) {
    if (child.type === 'sinf') {
      const sinfChildren = iterBoxes(buf, child.dataStart, child.end);
      for (const sc of sinfChildren) {
        if (sc.type === 'frma' && sc.end - sc.dataStart >= 4) {
          outType = readFourCC(buf, sc.dataStart);
        } else if (sc.type === 'schm' && sc.end - sc.dataStart >= 8) {
          // FullBox: version(1) + flags(3) + scheme_type(4)
          encInfo.schemeType = readFourCC(buf, sc.dataStart + 4);
        } else if (sc.type === 'schi') {
          for (const tc of iterBoxes(buf, sc.dataStart, sc.end)) {
            if (tc.type === 'tenc' && tc.end - tc.dataStart >= 24) {
              // FullBox: version(1) + flags(3) + reserved(1) + crypt/skip(1) + isProtected(1) + defaultPerSampleIVSize(1) + KID(16)
              const p = tc.dataStart;
              const ivSize = buf[p + 7];
              encInfo.defaultPerSampleIVSize = ivSize;
              encInfo.defaultKID = buf.slice(p + 8, p + 24);
              if (ivSize === 0 && tc.end >= p + 25) {
                const constLen = buf[p + 24];
                if (tc.end >= p + 25 + constLen) {
                  encInfo.defaultConstantIV = buf.slice(p + 25, p + 25 + constLen);
                }
              }
            }
          }
        }
      }
      if (encInfo.schemeType && encInfo.schemeType !== 'cenc' && encInfo.schemeType !== 'cens') {
        throw fail('unsupported', `Unsupported MP4 encryption scheme: ${encInfo.schemeType}`);
      }
      // Drop sinf box from decrypted sample entry
      continue;
    }
    kept.push(buf.slice(child.start, child.end));
  }
  const fixedHeader = buf.slice(entryBox.dataStart, fixedHeaderEnd);
  return wrapBox(outType, [fixedHeader, ...kept]);
}

function rebuildContainer(buf, box, transformChild) {
  const children = iterBoxes(buf, box.dataStart, box.end);
  const parts = [];
  for (const child of children) {
    const res = transformChild(child);
    if (res !== null) parts.push(res);
  }
  return wrapBox(box.type, parts);
}

function patchFullBoxDuration(rawBox, durationSec, fallbackTimescale) {
  const copy = rawBox.slice();
  if (copy.length < 28) return copy;
  const dv = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
  const type = readFourCC(copy, 4);
  const version = copy[8];
  if (type === 'mvhd' || type === 'mdhd') {
    if (version === 0 && copy.length >= 28) {
      const timescale = dv.getUint32(20, false) || fallbackTimescale || 44100;
      const curDur = dv.getUint32(24, false);
      if (curDur === 0 && durationSec > 0) {
        dv.setUint32(24, Math.min(0xffffffff, Math.round(durationSec * timescale)), false);
      }
    } else if (version === 1 && copy.length >= 40) {
      const timescale = dv.getUint32(28, false) || fallbackTimescale || 44100;
      const curDur = dv.getBigUint64(32, false);
      if (curDur === 0n && durationSec > 0) {
        dv.setBigUint64(32, BigInt(Math.round(durationSec * timescale)), false);
      }
    }
  } else if (type === 'tkhd') {
    if (version === 0 && copy.length >= 32) {
      const curDur = dv.getUint32(28, false);
      if (curDur === 0 && durationSec > 0 && fallbackTimescale > 0) {
        dv.setUint32(28, Math.min(0xffffffff, Math.round(durationSec * fallbackTimescale)), false);
      }
    } else if (version === 1 && copy.length >= 44) {
      const curDur = dv.getBigUint64(36, false);
      if (curDur === 0n && durationSec > 0 && fallbackTimescale > 0) {
        dv.setBigUint64(36, BigInt(Math.round(durationSec * fallbackTimescale)), false);
      }
    }
  }
  return copy;
}

function cleanMoovBox(buf, moovBox, encInfo, durationSec) {
  let movieTimescale = 1000;
  // First read mvhd timescale + mvex/trex defaults
  for (const ch of iterBoxes(buf, moovBox.dataStart, moovBox.end)) {
    if (ch.type === 'mvhd') {
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const ver = buf[ch.dataStart];
      if (ver === 0 && ch.end >= ch.dataStart + 16) movieTimescale = dv.getUint32(ch.dataStart + 12, false) || 1000;
      else if (ver === 1 && ch.end >= ch.dataStart + 24) movieTimescale = dv.getUint32(ch.dataStart + 20, false) || 1000;
    } else if (ch.type === 'mvex') {
      for (const mc of iterBoxes(buf, ch.dataStart, ch.end)) {
        if (mc.type === 'trex' && mc.end >= mc.dataStart + 24) {
          const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
          encInfo.trexDefaultSampleSize = dv.getUint32(mc.dataStart + 16, false);
        }
      }
    }
  }

  return rebuildContainer(buf, moovBox, (child) => {
    if (child.type === 'pssh') return null;
    if (child.type === 'mvhd') {
      return patchFullBoxDuration(buf.slice(child.start, child.end), durationSec, movieTimescale);
    }
    if (child.type === 'trak') {
      return rebuildContainer(buf, child, (tc) => {
        if (tc.type === 'tkhd') {
          return patchFullBoxDuration(buf.slice(tc.start, tc.end), durationSec, movieTimescale);
        }
        if (tc.type === 'mdia') {
          return rebuildContainer(buf, tc, (mc) => {
            if (mc.type === 'mdhd') {
              return patchFullBoxDuration(buf.slice(mc.start, mc.end), durationSec, 44100);
            }
            if (mc.type === 'minf') {
              return rebuildContainer(buf, mc, (mfc) => {
                if (mfc.type === 'stbl') {
                  return rebuildContainer(buf, mfc, (sc) => {
                    if (sc.type === 'stsd') {
                      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
                      const entryCount = dv.getUint32(sc.dataStart + 4, false);
                      const entries = iterBoxes(buf, sc.dataStart + 8, sc.end);
                      const cleaned = entries.map((e) => inspectAndCleanStsdEntry(buf, e, encInfo));
                      const stsdHdr = buf.slice(sc.dataStart, sc.dataStart + 8);
                      new DataView(stsdHdr.buffer, stsdHdr.byteOffset, 8).setUint32(4, entryCount, false);
                      return wrapBox('stsd', [stsdHdr, ...cleaned]);
                    }
                    return buf.slice(sc.start, sc.end);
                  });
                }
                return buf.slice(mfc.start, mfc.end);
              });
            }
            return buf.slice(mc.start, mc.end);
          });
        }
        return buf.slice(tc.start, tc.end);
      });
    }
    return buf.slice(child.start, child.end);
  });
}

function parseSencBox(buf, dataStart, end, defaultIVSize) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = (buf[dataStart + 1] << 16) | (buf[dataStart + 2] << 8) | buf[dataStart + 3];
  const hasSubSamples = (flags & 0x02) !== 0;
  const sampleCount = dv.getUint32(dataStart + 4, false);
  let pos = dataStart + 8;
  const ivSize = (typeof defaultIVSize === 'number' && defaultIVSize >= 0) ? defaultIVSize : 8;
  const entries = new Array(sampleCount);
  for (let i = 0; i < sampleCount; i++) {
    if (pos + ivSize > end) throw new Error('Truncated senc IV');
    const iv = ivSize > 0 ? buf.subarray(pos, pos + ivSize) : new Uint8Array(0);
    pos += ivSize;
    let subSamples = null;
    if (hasSubSamples) {
      if (pos + 2 > end) throw new Error('Truncated senc subsample count');
      const subCount = dv.getUint16(pos, false);
      pos += 2;
      subSamples = new Array(subCount);
      for (let j = 0; j < subCount; j++) {
        if (pos + 6 > end) throw new Error('Truncated senc subsample entry');
        const clear = dv.getUint16(pos, false);
        const prot = dv.getUint32(pos + 2, false);
        pos += 6;
        subSamples[j] = [clear, prot];
      }
    }
    entries[i] = { iv, subSamples };
  }
  return entries;
}

function parseTfhd(buf, box, fallbackSampleSize) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = (buf[box.dataStart + 1] << 16) | (buf[box.dataStart + 2] << 8) | buf[box.dataStart + 3];
  let pos = box.dataStart + 8; // version/flags(4) + track_ID(4)
  let baseDataOffset = null;
  let defaultSampleSize = fallbackSampleSize || 0;
  if (flags & 0x000001) {
    baseDataOffset = Number(dv.getBigUint64(pos, false));
    pos += 8;
  }
  if (flags & 0x000002) pos += 4; // sample_description_index
  if (flags & 0x000008) pos += 4; // default_sample_duration
  if (flags & 0x000010) {
    defaultSampleSize = dv.getUint32(pos, false);
    pos += 4;
  }
  return { flags, baseDataOffset, defaultSampleSize };
}

function parseTrun(buf, box, defaultSampleSize) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = (buf[box.dataStart + 1] << 16) | (buf[box.dataStart + 2] << 8) | buf[box.dataStart + 3];
  const sampleCount = dv.getUint32(box.dataStart + 4, false);
  let pos = box.dataStart + 8;
  let dataOffset = null;
  let dataOffsetRelPos = -1;
  if (flags & 0x000001) {
    dataOffsetRelPos = pos - box.start;
    dataOffset = dv.getInt32(pos, false);
    pos += 4;
  }
  if (flags & 0x000004) pos += 4; // first_sample_flags
  const sizes = new Uint32Array(sampleCount);
  const hasDur = (flags & 0x000100) !== 0;
  const hasSize = (flags & 0x000200) !== 0;
  const hasFlags = (flags & 0x000400) !== 0;
  const hasCto = (flags & 0x000800) !== 0;
  for (let i = 0; i < sampleCount; i++) {
    if (hasDur) pos += 4;
    if (hasSize) {
      sizes[i] = dv.getUint32(pos, false);
      pos += 4;
    } else {
      sizes[i] = defaultSampleSize;
    }
    if (hasFlags) pos += 4;
    if (hasCto) pos += 4;
  }
  return { sampleCount, dataOffset, dataOffsetRelPos, sizes };
}

function decryptCencMp4(rawBytes, contentKey16, durationSeconds = 0) {
  const hasNativeCtrBatch = typeof host !== 'undefined' && host && host.crypto &&
    typeof host.crypto.aesCtrBatch === 'function';
  let rk = null;
  const ensureRk = () => {
    if (!rk) rk = aes128ExpandKey(contentKey16);
    return rk;
  };
  const topBoxes = iterBoxes(rawBytes, 0, rawBytes.length);
  const encInfo = {
    defaultPerSampleIVSize: 8,
    defaultConstantIV: null,
    defaultKID: null,
    schemeType: '',
    trexDefaultSampleSize: 0
  };
  const outChunks = [];
  let currentOutOffset = 0;
  const pushChunk = (chunk) => {
    outChunks.push(chunk);
    currentOutOffset += chunk.length;
  };
  let pendingMoof = null;

  for (const box of topBoxes) {
    if (box.type === 'ftyp') {
      pushChunk(rawBytes.subarray(box.start, box.end));
    } else if (box.type === 'moov') {
      pushChunk(cleanMoovBox(rawBytes, box, encInfo, durationSeconds));
    } else if (box.type === 'sidx' || box.type === 'pssh' || box.type === 'mfra') {
      // Drop stale sidx/mfra byte-offset tables & pssh boxes after moof rewrite
      continue;
    } else if (box.type === 'moof') {
      pendingMoof = box;
    } else if (box.type === 'mdat' && pendingMoof !== null) {
      const moofBox = pendingMoof;
      pendingMoof = null;
      // Decrypt mdat payload in-place to avoid duplicating large audio buffers in 128 MB JSVM heap
      const mdatView = rawBytes.subarray(box.start, box.end);

      // Process each traf inside moof
      const moofChildren = iterBoxes(rawBytes, moofBox.dataStart, moofBox.end);
      const newMoofParts = [];
      const trafPatchMeta = [];
      const batchOffsets = [];
      const batchLengths = [];
      const batchIvChunks = [];

      for (const mc of moofChildren) {
        if (mc.type !== 'traf') {
          newMoofParts.push(rawBytes.subarray(mc.start, mc.end));
          continue;
        }
        const trafChildren = iterBoxes(rawBytes, mc.dataStart, mc.end);
        let tfhd = { flags: 0, baseDataOffset: null, defaultSampleSize: encInfo.trexDefaultSampleSize };
        let sencEntries = null;
        const truns = [];
        const keptTrafParts = [];

        for (const tc of trafChildren) {
          if (tc.type === 'tfhd') {
            tfhd = parseTfhd(rawBytes, tc, encInfo.trexDefaultSampleSize);
            keptTrafParts.push(rawBytes.slice(tc.start, tc.end));
          } else if (tc.type === 'senc') {
            sencEntries = parseSencBox(rawBytes, tc.dataStart, tc.end, encInfo.defaultPerSampleIVSize);
            // strip senc
          } else if (tc.type === 'saiz' || tc.type === 'saio') {
            // strip encryption auxiliary info
          } else if (tc.type === 'uuid' && tc.end - tc.dataStart >= 24 &&
                     bytesToHex(rawBytes.subarray(tc.dataStart, tc.dataStart + 16)) === PIFF_SENC_UUID_HEX) {
            sencEntries = parseSencBox(rawBytes, tc.dataStart + 16, tc.end, encInfo.defaultPerSampleIVSize);
            // strip PiffSampleEncryptionBox
          } else if (tc.type === 'trun') {
            const trunInfo = parseTrun(rawBytes, tc, tfhd.defaultSampleSize);
            const trunCopy = rawBytes.slice(tc.start, tc.end);
            truns.push({ info: trunInfo, copy: trunCopy });
            keptTrafParts.push(trunCopy);
          } else {
            keptTrafParts.push(rawBytes.subarray(tc.start, tc.end));
          }
        }

        const origBasePos = tfhd.baseDataOffset !== null ? tfhd.baseDataOffset : moofBox.start;
        const trunRelToMdat = [];

        // Decrypt samples referenced by truns inside mdatView
        let sencIdx = 0;
        let runningOffsetInMdat = box.hdrSize;
        for (const t of truns) {
          const ti = t.info;
          if (ti.dataOffset !== null) {
            const absSampleStart = origBasePos + ti.dataOffset;
            const relToMdat = absSampleStart - box.start;
            trunRelToMdat.push(relToMdat);
            if (relToMdat >= box.hdrSize && relToMdat <= mdatView.length) {
              runningOffsetInMdat = relToMdat;
            }
          } else {
            trunRelToMdat.push(null);
          }
          if ((sencEntries && sencEntries.length > 0) || (encInfo.defaultPerSampleIVSize === 0 && encInfo.defaultConstantIV)) {
            for (let s = 0; s < ti.sampleCount; s++) {
              const sampleSize = ti.sizes[s];
              if (runningOffsetInMdat + sampleSize > mdatView.length) {
                throw new Error('CENC sample exceeds mdat boundary');
              }
              const se = (sencEntries && sencIdx < sencEntries.length) ? sencEntries[sencIdx++] : null;
              const ivSrc = (se && se.iv && se.iv.length > 0) ? se.iv : encInfo.defaultConstantIV;
              if (ivSrc && ivSrc.length > 0 && sampleSize > 0) {
                const iv16 = new Uint8Array(16);
                iv16.set(ivSrc.subarray(0, Math.min(16, ivSrc.length)), 0);
                if (!se || !se.subSamples || se.subSamples.length === 0) {
                  if (hasNativeCtrBatch) {
                    batchOffsets.push(runningOffsetInMdat);
                    batchLengths.push(sampleSize);
                    batchIvChunks.push(iv16);
                  } else {
                    aes128CtrXor(ensureRk(), iv16, mdatView, runningOffsetInMdat, sampleSize, 0);
                  }
                } else {
                  let sPos = runningOffsetInMdat;
                  let ksPos = 0;
                  for (const [clearLen, protLen] of se.subSamples) {
                    sPos += clearLen;
                    if (protLen > 0) {
                      ksPos = aes128CtrXor(ensureRk(), iv16, mdatView, sPos, protLen, ksPos);
                      sPos += protLen;
                    }
                  }
                }
              }
              runningOffsetInMdat += sampleSize;
            }
          }
        }

        trafPatchMeta.push({
          hasBaseOffset: (tfhd.flags & 0x000001) !== 0,
          origBasePos,
          trunRelToMdat
        });
        newMoofParts.push(wrapBox('traf', keptTrafParts));
      }

      // Run native hardware-accelerated batch AES-128-CTR in one bridge call when available
      if (hasNativeCtrBatch && batchOffsets.length > 0) {
        const ivsConcat = new Uint8Array(batchIvChunks.length * 16);
        for (let i = 0; i < batchIvChunks.length; i++) {
          ivsConcat.set(batchIvChunks[i], i * 16);
        }
        host.crypto.aesCtrBatch(contentKey16, mdatView, ivsConcat, batchOffsets, batchLengths);
      }

      const moofOutOffset = currentOutOffset;
      const newMoof = wrapBox('moof', newMoofParts);
      const moofDv = new DataView(newMoof.buffer, newMoof.byteOffset, newMoof.byteLength);

      // Rewrite both tfhd.base_data_offset (if present) and trun.data_offset accurately for the rebuilt layout
      let trafIdx = 0;
      for (const mc of iterBoxes(newMoof, 8, newMoof.length)) {
        if (mc.type !== 'traf') continue;
        const meta = trafPatchMeta[trafIdx++] || { hasBaseOffset: false, origBasePos: moofBox.start, trunRelToMdat: [] };
        const hasAnyTrunDataOffset = meta.trunRelToMdat.some((v) => v !== null);
        let trunIdx = 0;
        for (const tc of iterBoxes(newMoof, mc.dataStart, mc.end)) {
          if (tc.type === 'tfhd' && meta.hasBaseOffset) {
            if (hasAnyTrunDataOffset) {
              // Anchor base_data_offset at the new moof start so trun.data_offset is relative to newMoof
              moofDv.setBigUint64(tc.dataStart + 8, BigInt(moofOutOffset), false);
            } else {
              // No trun data_offset: point base_data_offset directly to the shifted position inside mdat
              const relToMdat = meta.origBasePos - box.start;
              moofDv.setBigUint64(tc.dataStart + 8, BigInt(moofOutOffset + newMoof.length + relToMdat), false);
            }
          } else if (tc.type === 'trun') {
            const relToMdat = meta.trunRelToMdat[trunIdx++];
            const f = (newMoof[tc.dataStart + 1] << 16) | (newMoof[tc.dataStart + 2] << 8) | newMoof[tc.dataStart + 3];
            if ((f & 0x000001) !== 0 && relToMdat !== null && relToMdat !== undefined) {
              moofDv.setInt32(tc.dataStart + 8, newMoof.length + relToMdat, false);
            }
          }
        }
      }

      pushChunk(newMoof);
      pushChunk(mdatView);
    } else {
      pushChunk(rawBytes.subarray(box.start, box.end));
    }
  }

  return concatBytes(...outChunks);
}

// ============================================================================
// 5. Apple Music Developer Token & AMP API Client
// ============================================================================

let _devTokenInflight = null;

function parseJwtExpiryMs(jwt) {
  try {
    const parts = String(jwt || '').split('.');
    if (parts.length < 2) return 0;
    const json = new TextDecoder().decode(base64ToBytes(parts[1]));
    const obj = JSON.parse(json);
    return obj && typeof obj.exp === 'number' ? obj.exp * 1000 : 0;
  } catch (_) {
    return 0;
  }
}

function jwtIsWebPlayKid(jwt) {
  try {
    const parts = String(jwt || '').split('.');
    if (parts.length < 2) return false;
    const json = new TextDecoder().decode(base64ToBytes(parts[0]));
    const hdr = JSON.parse(json);
    return hdr && hdr.kid === 'WebPlayKid';
  } catch (_) {
    return false;
  }
}

function extractDeveloperJwtFromJs(jsBody) {
  const re = /eyJ[A-Za-z0-9_\-=]{10,}\.[A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+/g;
  const now = Date.now();
  let fallback = '';
  let m;
  while ((m = re.exec(jsBody)) !== null) {
    const cand = m[0];
    const exp = parseJwtExpiryMs(cand);
    if (exp > 0 && exp <= now + 60000) continue;
    if (jwtIsWebPlayKid(cand)) return cand;
    if (!fallback) fallback = cand;
  }
  return fallback;
}

async function getDeveloperToken(forceRefresh = false) {
  if (!forceRefresh) {
    const cached = storeGet(STORAGE_DEV_TOKEN);
    if (cached && cached.token && cached.expiresAt > Date.now() + DEV_TOKEN_SAFETY_MS) {
      return cached.token;
    }
  }
  if (_devTokenInflight) return _devTokenInflight;

  const task = (async () => {
    const htmlRes = await fetch(`${MUSIC_WEB_BASE}/us/browse`, {
      headers: { 'User-Agent': DEFAULT_UA, 'Accept': 'text/html' }
    });
    if (!htmlRes.ok) throw fail('network', `Failed to load Apple Music web page (HTTP ${htmlRes.status})`);
    const html = await htmlRes.text();
    const jsMatches = html.match(/\/assets\/index[~-][^"'\s>]+\.js/g) || [];
    const uniqueJs = Array.from(new Set(jsMatches));
    if (uniqueJs.length === 0) {
      throw fail('unavailable', 'Could not locate Apple Music web player bundle');
    }

    let token = '';
    for (const relPath of uniqueJs.slice(0, 4)) {
      const jsRes = await fetch(`${MUSIC_WEB_BASE}${relPath}`, {
        headers: { 'User-Agent': DEFAULT_UA, 'Referer': `${MUSIC_WEB_BASE}/` }
      });
      if (!jsRes.ok) continue;
      const jsText = await jsRes.text();
      token = extractDeveloperJwtFromJs(jsText);
      if (token) break;
    }
    if (!token) {
      throw fail('unavailable', 'Failed to extract Apple Music developer token');
    }
    const expMs = parseJwtExpiryMs(token) || (Date.now() + 12 * 60 * 60 * 1000);
    storeSet(STORAGE_DEV_TOKEN, { token, expiresAt: expMs, updatedAt: Date.now() });
    return token;
  })();

  _devTokenInflight = task;
  try {
    return await task;
  } finally {
    if (_devTokenInflight === task) _devTokenInflight = null;
  }
}

function getSession() {
  const s = storeGet(STORAGE_SESSION);
  if (s && typeof s === 'object' && safeStr(s.mediaUserToken, 4096)) {
    return s;
  }
  const manual = extractMediaUserToken(readSetting('mediaUserToken'));
  if (manual) {
    return {
      mediaUserToken: manual,
      storefront: normalizeStorefront(readSetting('storefront')) || 'us',
      name: tr('Apple Music Account'),
      id: 'apple-music-user'
    };
  }
  return null;
}

function normalizeStorefront(raw) {
  const s = safeStr(raw, 8).toLowerCase();
  return /^[a-z]{2}$/.test(s) ? s : '';
}

function getEffectiveStorefront() {
  const override = normalizeStorefront(readSetting('storefront'));
  if (override) return override;
  const sess = getSession();
  if (sess && normalizeStorefront(sess.storefront)) return normalizeStorefront(sess.storefront);
  return hostLanguage().startsWith('zh') ? 'cn' : 'us';
}

function extractMediaUserToken(raw) {
  if (raw === null || raw === undefined) return '';
  const full = String(raw).replace(/\0/g, '').trim();
  if (!full) return '';
  const stripQuotes = (v) => {
    let t = v.trim();
    if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
      t = t.slice(1, -1).trim();
    }
    return t;
  };
  const m = /(?:^|[;\s])media-user-token=([^;\r\n]+)/i.exec(full);
  if (m && m[1]) {
    const rawVal = stripQuotes(m[1]);
    try { return safeStr(decodeURIComponent(rawVal), 4096); } catch (_) { return safeStr(rawVal, 4096); }
  }
  const clean = stripQuotes(full);
  if (!clean.includes('=') && clean.length >= 20) return safeStr(clean, 4096);
  if ((clean.endsWith('=') || clean.endsWith('==')) && !clean.includes(';')) {
    return safeStr(clean, 4096);
  }
  return '';
}

async function ampRequest(method, path, { query, body, auth = false, _retriedDev = false } = {}) {
  const devToken = await getDeveloperToken(_retriedDev);
  const sess = getSession();
  if (auth && (!sess || !sess.mediaUserToken)) {
    throw fail('signIn', tr('Please sign in to Apple Music first'));
  }

  let url = path.startsWith('http://') || path.startsWith('https://') ? path : `${AMP_API_BASE}${path}`;
  if (query && typeof query === 'object') {
    const usp = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      usp.set(k, String(v));
    }
    const qs = usp.toString();
    if (qs) url += (url.includes('?') ? '&' : '?') + qs;
  }

  const headers = {
    'Authorization': `Bearer ${devToken}`,
    'Origin': MUSIC_WEB_BASE,
    'Referer': `${MUSIC_WEB_BASE}/`,
    'User-Agent': DEFAULT_UA,
    'Accept': 'application/json'
  };
  if (sess && sess.mediaUserToken) {
    headers['Media-User-Token'] = sess.mediaUserToken;
  }
  let bodyStr = undefined;
  if (body !== undefined && body !== null) {
    headers['Content-Type'] = 'application/json';
    bodyStr = typeof body === 'string' ? body : JSON.stringify(body);
  }

  const res = await fetch(url, { method, headers, body: bodyStr });
  if (res.status === 401 && !_retriedDev) {
    return ampRequest(method, path, { query, body, auth, _retriedDev: true });
  }
  if (res.status === 204 || res.status === 202) {
    return {};
  }
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : {}; } catch (_) {}

  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      if (auth) throw fail('signIn', tr('Apple Music session expired, please sign in again'));
    }
    const errDetail = json && Array.isArray(json.errors) && json.errors[0]
      ? (json.errors[0].detail || json.errors[0].title || `HTTP ${res.status}`)
      : `HTTP ${res.status}`;
    throw fail(res.status >= 500 ? 'network' : 'unavailable', `Apple Music API error: ${errDetail}`);
  }
  return json || {};
}

// ============================================================================
// 6. Apple Music -> MyGo Music Data Mappers
// ============================================================================

function formatArtworkUrl(artwork, size = 600) {
  if (!artwork || typeof artwork.url !== 'string' || !artwork.url) return undefined;
  return artwork.url
    .replace(/\{w\}/g, String(size))
    .replace(/\{h\}/g, String(size))
    .replace(/\{f\}/g, 'jpg');
}

function mapSong(item) {
  if (!item || typeof item !== 'object') return null;
  const attr = item.attributes || {};
  const catalogId =
    (attr.playParams && attr.playParams.catalogId) ||
    (item.relationships && item.relationships.catalog && item.relationships.catalog.data &&
      item.relationships.catalog.data[0] && item.relationships.catalog.data[0].id) ||
    '';
  const id = String(catalogId || item.id || '');
  if (!id) return null;
  const artistName = safeStr(attr.artistName, 200) || 'Unknown Artist';
  const artistRel = item.relationships && item.relationships.artists && Array.isArray(item.relationships.artists.data)
    ? item.relationships.artists.data
    : [];
  const artists = artistRel.length > 0
    ? artistRel.map((a) => ({
        id: String(a.id || ''),
        name: safeStr((a.attributes && a.attributes.name) || artistName, 200)
      }))
    : [{ id: '', name: artistName }];
  const albumRel = item.relationships && item.relationships.albums && Array.isArray(item.relationships.albums.data) && item.relationships.albums.data[0];
  const albumId = albumRel ? String(albumRel.id || '') : '';
  const imageUrl = formatArtworkUrl(attr.artwork, 600);
  const album = {
    id: albumId,
    name: safeStr(attr.albumName, 240) || '',
    ...(imageUrl ? { imageUrl } : {})
  };
  return {
    id,
    name: safeStr(attr.name, 240) || 'Untitled',
    artists,
    album,
    duration: Number(attr.durationInMillis) || 0,
    ...(attr.trackNumber ? { trackNumber: Number(attr.trackNumber) } : {}),
    ...(attr.discNumber ? { discNumber: Number(attr.discNumber) } : {}),
    ...(attr.contentRating === 'explicit' ? { explicit: true } : {})
  };
}

function mapAlbum(item) {
  if (!item || typeof item !== 'object') return null;
  const attr = item.attributes || {};
  const id = String(
    (attr.playParams && attr.playParams.catalogId) || item.id || ''
  );
  if (!id) return null;
  const imageUrl = formatArtworkUrl(attr.artwork, 600);
  const released = safeStr(attr.releaseDate, 32);
  const year = released ? Number(released.slice(0, 4)) : undefined;
  return {
    id,
    name: safeStr(attr.name, 240) || 'Untitled Album',
    artists: [{ id: '', name: safeStr(attr.artistName, 200) || '' }],
    ...(imageUrl ? { imageUrl } : {}),
    ...(released ? { released } : {}),
    ...(year && Number.isFinite(year) ? { year } : {}),
    ...(attr.trackCount ? { trackCount: Number(attr.trackCount) } : {}),
    ...(item.type === 'library-albums' ? { saved: true } : {})
  };
}

function mapArtist(item) {
  if (!item || typeof item !== 'object') return null;
  const attr = item.attributes || {};
  const id = String(item.id || '');
  if (!id) return null;
  const imageUrl = formatArtworkUrl(attr.artwork, 600);
  return {
    id,
    name: safeStr(attr.name, 200) || 'Unknown Artist',
    ...(imageUrl ? { imageUrl } : {})
  };
}

function mapPlaylist(item) {
  if (!item || typeof item !== 'object') return null;
  const attr = item.attributes || {};
  const id = String(item.id || '');
  if (!id) return null;
  const imageUrl = formatArtworkUrl(attr.artwork, 600);
  const desc = attr.description && typeof attr.description === 'object'
    ? safeStr(attr.description.standard || attr.description.short, 400)
    : safeStr(attr.description, 400);
  const isLibraryPl = item.type === 'library-playlists' || id.startsWith('p.');
  const isFavorited = Array.isArray(attr.tags) && attr.tags.includes('favorited');
  return {
    id,
    name: safeStr(attr.name, 240) || 'Untitled Playlist',
    ...(imageUrl ? { imageUrl } : {}),
    ...(desc ? { description: desc } : {}),
    ...(attr.curatorName ? { owner: safeStr(attr.curatorName, 120) } : {}),
    ...(isLibraryPl ? { mine: attr.canEdit !== false } : {}),
    ...(isFavorited ? { fixed: true } : {})
  };
}

function mapStation(item) {
  if (!item || typeof item !== 'object') return null;
  const attr = item.attributes || {};
  const id = String(item.id || '');
  if (!id) return null;
  const imageUrl = formatArtworkUrl(attr.artwork, 600);
  const desc = attr.editorialNotes
    ? safeStr(attr.editorialNotes.short || attr.editorialNotes.tagline || attr.editorialNotes.standard, 300)
    : '';
  return {
    id,
    name: safeStr(attr.name, 200) || 'Apple Music Radio',
    ...(imageUrl ? { imageUrl } : {}),
    ...(desc ? { description: desc } : {})
  };
}

// ============================================================================
// 7. TTML Word-Synced Lyrics Parser (+ LRCLIB Fallback)
// ============================================================================

function parseTtmlTimeMs(raw) {
  if (!raw) return undefined;
  const s = String(raw).trim();
  if (!s) return undefined;
  if (s.endsWith('ms')) {
    const v = parseFloat(s.slice(0, -2));
    return Number.isFinite(v) ? Math.round(v) : undefined;
  }
  if (s.endsWith('s')) {
    const v = parseFloat(s.slice(0, -1));
    return Number.isFinite(v) ? Math.round(v * 1000) : undefined;
  }
  const parts = s.split(':');
  if (parts.length === 3) {
    const h = parseFloat(parts[0]), m = parseFloat(parts[1]), sec = parseFloat(parts[2]);
    if ([h, m, sec].every(Number.isFinite)) return Math.round((h * 3600 + m * 60 + sec) * 1000);
  } else if (parts.length === 2) {
    const m = parseFloat(parts[0]), sec = parseFloat(parts[1]);
    if ([m, sec].every(Number.isFinite)) return Math.round((m * 60 + sec) * 1000);
  } else {
    const sec = parseFloat(s);
    if (Number.isFinite(sec)) return Math.round(sec * 1000);
  }
  return undefined;
}

function decodeXml(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#39;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)));
}

function stripTags(str) {
  return decodeXml(String(str || '').replace(/<[^>]+>/g, ''));
}

function unwrapNestedBgSpans(inner) {
  let out = '';
  let pos = 0;
  const openRe = /<span\b[^>]*\bttm:role="x-bg"[^>]*>/gi;
  while (pos < inner.length) {
    openRe.lastIndex = pos;
    const m = openRe.exec(inner);
    if (!m) {
      out += inner.slice(pos);
      break;
    }
    const start = m.index;
    const bodyStart = start + m[0].length;
    // Find matching closing </span> with nesting depth tracking
    let depth = 1;
    let scan = bodyStart;
    const tagRe = /<\/?span\b[^>]*>/gi;
    let closeStart = -1;
    let closeEnd = -1;
    while (scan < inner.length) {
      tagRe.lastIndex = scan;
      const tm = tagRe.exec(inner);
      if (!tm) break;
      if (tm[0].startsWith('</')) {
        depth--;
        if (depth === 0) {
          closeStart = tm.index;
          closeEnd = tm.index + tm[0].length;
          break;
        }
      } else if (!tm[0].endsWith('/>')) {
        depth++;
      }
      scan = tm.index + tm[0].length;
    }
    if (closeStart < 0) {
      out += inner.slice(pos);
      break;
    }
    const body = inner.slice(bodyStart, closeStart);
    out += inner.slice(pos, start);
    if (/<span\b/i.test(body)) {
      // Unwrap outer x-bg container so inner timed word spans parse cleanly without truncating at 1st </span>
      out += body;
    } else {
      // Leaf x-bg span with direct timing attributes: keep intact
      out += inner.slice(start, closeEnd);
    }
    pos = closeEnd;
  }
  return out;
}

function parseAppleTTML(ttml) {
  if (!ttml || typeof ttml !== 'string') return null;
  const preferredLang = hostLanguage().toLowerCase();
  const preferredPrefix = preferredLang.split('-')[0];
  let bestTransScore = -1;
  let translations = new Map();
  const tbRe = /<translation\b([^>]*)>([\s\S]*?)<\/translation>/gi;
  let tb;
  while ((tb = tbRe.exec(ttml)) !== null) {
    const tAttrs = tb[1] || '';
    const tType = (/\btype="([^"]+)"/i.exec(tAttrs)?.[1] || '').toLowerCase();
    const tLang = (/\b(?:xml:)?lang="([^"]+)"/i.exec(tAttrs)?.[1] || '').toLowerCase();
    let score = tType === 'pronunciation' ? 1 : 10;
    if (tLang && tType !== 'pronunciation') {
      if (tLang === preferredLang) score = 100;
      else if (preferredPrefix && tLang.startsWith(preferredPrefix)) score = 80;
      else if (tLang.startsWith('zh') && preferredPrefix === 'zh') score = 70;
      else score = 20;
    }
    const blockMap = new Map();
    const txRe = /<text\b([^>]*)>([\s\S]*?)<\/text>/gi;
    let tx;
    while ((tx = txRe.exec(tb[2])) !== null) {
      const f = /(?:itunes:)?for="([^"]+)"/i.exec(tx[1]);
      const body = stripTags(tx[2]).trim();
      if (f && body) blockMap.set(f[1], body);
    }
    if (blockMap.size > 0 && score > bestTransScore) {
      bestTransScore = score;
      translations = blockMap;
    }
  }

  const lines = [];
  const pRe = /<p\b([^>]*)>([\s\S]*?)<\/p>/gi;
  let pm;
  while ((pm = pRe.exec(ttml)) !== null) {
    const attrs = pm[1];
    let inner = pm[2];
    const start = parseTtmlTimeMs(/\bbegin="([^"]+)"/i.exec(attrs)?.[1]);
    if (start === undefined) continue;
    const end = parseTtmlTimeMs(/\bend="([^"]+)"/i.exec(attrs)?.[1]);
    const key = /\bitunes:key="([^"]+)"/i.exec(attrs)?.[1];

    let inlineTrans = '';
    inner = inner.replace(/<span\b[^>]*ttm:role="x-translation"[^>]*>([\s\S]*?)<\/span>/gi, (_, t) => {
      const clean = stripTags(t).trim();
      if (clean) inlineTrans = clean;
      return '';
    });
    inner = inner.replace(/<span\b[^>]*ttm:role="x-roman"[^>]*>[\s\S]*?<\/span>/gi, '');
    const translation = inlineTrans || (key ? translations.get(key) : undefined);

    const flatInner = unwrapNestedBgSpans(inner);
    const words = [];
    const spanRe = /<span\b([^>]*)>([\s\S]*?)<\/span>(\s*)/gi;
    let sm;
    while ((sm = spanRe.exec(flatInner)) !== null) {
      const sAttrs = sm[1];
      const sBody = sm[2];
      const trail = sm[3] ? ' ' : '';
      const ws = parseTtmlTimeMs(/\bbegin="([^"]+)"/i.exec(sAttrs)?.[1]);
      const we = parseTtmlTimeMs(/\bend="([^"]+)"/i.exec(sAttrs)?.[1]);
      const wt = stripTags(sBody) + trail;
      if (ws !== undefined && we !== undefined && wt) {
        words.push({ start: ws, end: we, text: wt });
      }
    }

    const text = words.length > 0
      ? words.map((w) => w.text).join('').replace(/\s+/g, ' ').trim()
      : stripTags(flatInner).replace(/\s+/g, ' ').trim();
    if (!text) continue;
    const line = { start, text };
    if (end !== undefined && end >= start) line.end = end;
    if (words.length > 0) line.words = words;
    if (translation) line.translation = translation;
    lines.push(line);
  }
  return lines.length > 0 ? { lines } : null;
}

// ============================================================================
// 8. 256 kbps AAC WebPlayback + Widevine L3 + fMP4 CENC Playback Pipeline
// ============================================================================

function parseHlsAttrs(raw) {
  const attrs = {};
  const re = /([A-Z0-9-]+)=("([^"]*)"|[^,]*)/gi;
  let m;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1].toUpperCase()] = m[3] !== undefined ? m[3] : m[2].trim();
  }
  return attrs;
}

function resolveUrl(base, rel) {
  if (/^https?:\/\//i.test(rel)) return rel;
  try {
    return new URL(rel, base).href;
  } catch (_) {
    const idx = base.lastIndexOf('/');
    return idx >= 0 ? base.slice(0, idx + 1) + rel : rel;
  }
}

function parseAacHlsPlaylist(body, baseUrl) {
  const lines = String(body || '').split(/\r?\n/);
  let mediaUri = '';
  let keyUri = '';
  let kidB64 = '';
  let duration = 0;
  let hasExplicitWv = false;
  let expectSegmentUri = false;
  const segments = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('#EXT-X-KEY:')) {
      const attrs = parseHlsAttrs(line.slice('#EXT-X-KEY:'.length));
      const uri = attrs.URI || '';
      if (!uri) continue;
      const fmt = (attrs.KEYFORMAT || '').toLowerCase();
      const isWv = fmt.includes(WIDEVINE_SYS_ID_STR) || fmt.includes(WIDEVINE_SYS_ID_HEX);
      const isFallback = !fmt && !uri.startsWith('skd://') && uri.includes(',');
      if (isWv || (!hasExplicitWv && isFallback)) {
        const comma = uri.indexOf(',');
        if (comma >= 0 && comma + 1 < uri.length) {
          keyUri = uri;
          kidB64 = uri.slice(comma + 1).trim();
          if (isWv) hasExplicitWv = true;
        }
      }
    } else if (line.startsWith('#EXT-X-MAP:')) {
      const attrs = parseHlsAttrs(line.slice('#EXT-X-MAP:'.length));
      if (attrs.URI && !mediaUri) {
        mediaUri = resolveUrl(baseUrl, attrs.URI);
      }
    } else if (line.startsWith('#EXTINF:')) {
      const v = parseFloat(line.slice('#EXTINF:'.length).split(',')[0]);
      if (Number.isFinite(v) && v > 0) duration += v;
      expectSegmentUri = true;
    } else if (!line.startsWith('#')) {
      if (expectSegmentUri) {
        segments.push(resolveUrl(baseUrl, line));
        expectSegmentUri = false;
      }
    }
  }

  if (!mediaUri && segments.length > 0) {
    mediaUri = segments[0];
  }
  if (!mediaUri) throw fail('unavailable', tr('Apple Music has no playable AAC stream for this song'));
  if (!keyUri || !kidB64) throw fail('unavailable', 'Apple Music playlist missing Widevine key metadata');
  const distinctSegments = segments.filter((u) => u && u !== mediaUri);
  const isMultiSegment = distinctSegments.length > 0;
  return {
    mediaUri,
    segments: isMultiSegment ? segments : [],
    isMultiSegment,
    keyUri,
    kidB64,
    duration
  };
}

function readMapCache(key) {
  const raw = storeGet(key);
  return raw && typeof raw === 'object' ? raw : {};
}

function writeMapCache(key, map, maxEntries) {
  const keys = Object.keys(map);
  if (keys.length > maxEntries) {
    const trimmed = {};
    const slice = keys.slice(keys.length - Math.floor(maxEntries * 0.8));
    for (const k of slice) trimmed[k] = map[k];
    storeSet(key, trimmed);
    return;
  }
  storeSet(key, map);
}

async function postWebPlaybackEndpoint(endpoint, payload, { extraHeaders = null, _retriedDev = false } = {}) {
  const sess = getSession();
  if (!sess || !sess.mediaUserToken) {
    throw fail('signIn', tr('Please sign in to Apple Music first'));
  }
  const devToken = await getDeveloperToken(_retriedDev);
  const headers = {
    'Authorization': `Bearer ${devToken}`,
    'Media-User-Token': sess.mediaUserToken,
    'X-Apple-Music-User-Token': sess.mediaUserToken,
    'Origin': MUSIC_WEB_BASE,
    'Referer': `${MUSIC_WEB_BASE}/`,
    'User-Agent': DEFAULT_UA,
    'Content-Type': 'application/json',
    'Accept': 'application/json'
  };
  if (extraHeaders && typeof extraHeaders === 'object') {
    for (const [k, v] of Object.entries(extraHeaders)) {
      if (v !== undefined && v !== null) headers[k] = String(v);
    }
  }
  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload)
  });
  if (res.status === 401 && !_retriedDev) {
    return postWebPlaybackEndpoint(endpoint, payload, { extraHeaders, _retriedDev: true });
  }
  const text = await res.text();
  let doc = null;
  try { doc = JSON.parse(text); } catch (_) {}
  if (!res.ok) {
    if (res.status === 401 || res.status === 403) {
      throw fail('signIn', tr('Apple Music session expired, please sign in again'));
    }
    throw fail(res.status >= 500 ? 'network' : 'unavailable', `Apple playback endpoint HTTP ${res.status}`);
  }
  if (!doc || typeof doc !== 'object') {
    throw fail('unavailable', 'Invalid Apple playback response');
  }
  const ft = doc.failureType !== undefined && doc.failureType !== null ? String(doc.failureType) : '';
  if (ft && ft !== '0') {
    if (ft === '2002') throw fail('signIn', tr('Apple Music session expired, please sign in again'));
    if (ft === '3076' || ft === '3077') {
      throw fail('unavailable', tr('This track is not available in your Apple Music region'));
    }
    throw fail('unavailable', safeStr(doc.customerMessage, 240) || `Apple Music rejected playback (${ft})`);
  }
  return doc;
}

async function resolveCatalogAdamId(trackId) {
  const id = safeStr(trackId, 128);
  if (/^\d+$/.test(id)) return id;
  if (id.startsWith('i.')) {
    const doc = await ampRequest('GET', `/v1/me/library/songs/${encodeURIComponent(id)}`, {
      query: { include: 'catalog', l: hostLanguage() },
      auth: true
    });
    const song = Array.isArray(doc.data) ? doc.data[0] : null;
    const cat = song && song.relationships && song.relationships.catalog && Array.isArray(song.relationships.catalog.data)
      ? song.relationships.catalog.data[0]
      : null;
    if (cat && cat.id && /^\d+$/.test(String(cat.id))) return String(cat.id);
    const pp = song && song.attributes && song.attributes.playParams && song.attributes.playParams.catalogId;
    if (pp && /^\d+$/.test(String(pp))) return String(pp);
  }
  return id;
}

async function acquireWidevineContentKey(adamId, media) {
  const kidRaw = base64ToBytes(media.kidB64);
  if (kidRaw.length === 0) throw fail('unavailable', 'Invalid Widevine KID');
  const kid16 = extractWidevineKid16(kidRaw);
  const kidHex = bytesToHex(kid16);

  const keyCache = readMapCache(STORAGE_WV_KEYS);
  if (typeof keyCache[kidHex] === 'string' && keyCache[kidHex].length === 32) {
    return hexToBytes(keyCache[kidHex]);
  }

  const wvSession = createWidevineSession(kid16);
  const licenseEndpoint = safeStr(media.keyServerUrl, 2048) || WEB_LICENSE_URL;
  const licDoc = await postWebPlaybackEndpoint(licenseEndpoint, {
    challenge: bytesToBase64(wvSession.challenge),
    uri: media.keyUri,
    'key-system': 'com.widevine.alpha',
    adamId: safeStr(media.songId, 128) || adamId,
    isLibrary: false,
    'user-initiated': true
  }, {
    extraHeaders: { 'X-Apple-Renewal': 'true' }
  });
  const licB64 = safeStr(licDoc.license, 65536);
  if (!licB64) {
    throw fail('unavailable', `Apple Music returned empty Widevine license (status=${licDoc.status || 0})`);
  }
  const keys = parseWidevineLicense(wvSession, base64ToBytes(licB64));
  let chosen = null;
  for (const k of keys) {
    if (k.type !== 2 || k.key.length !== 16) continue;
    if (!chosen) chosen = k.key;
    if (k.kid.length === 16 && constantTimeEqual(k.kid, kid16)) {
      chosen = k.key;
      break;
    }
  }
  if (!chosen) throw fail('unavailable', 'Widevine license contained no usable content key');

  keyCache[kidHex] = bytesToHex(chosen);
  writeMapCache(STORAGE_WV_KEYS, keyCache, MAX_WV_KEY_CACHE);
  return chosen;
}

function selectCencPlaylistAsset(song) {
  const assets = Array.isArray(song.assets) ? song.assets : [];
  // Prefer exact 28:ctrp256 (256 kbps AAC-LC CENC)
  const exact = assets.find((a) => a && a.flavor === '28:ctrp256' && a.URL);
  if (exact) {
    return { url: safeStr(exact.URL, 4096), bitRate: 256000, label: 'AAC 256k' };
  }
  // Fallback to highest-bitrate CENC ctrp asset (e.g., 32:ctrp64)
  let best = null;
  let bestKbps = -1;
  for (const a of assets) {
    if (!a || !a.URL || typeof a.flavor !== 'string') continue;
    const m = /^\d+:ctrp(\d+)$/i.exec(a.flavor.trim());
    if (m) {
      const kbps = Number(m[1]) || 0;
      if (kbps > bestKbps) {
        bestKbps = kbps;
        best = a;
      }
    }
  }
  if (best) {
    return {
      url: safeStr(best.URL, 4096),
      bitRate: bestKbps > 0 ? bestKbps * 1000 : 256000,
      label: bestKbps > 0 ? `AAC ${bestKbps}k` : 'AAC'
    };
  }
  // Final fallback only if song.assets did not carry a ctrp media playlist
  const fallbackUrl = safeStr(song['hls-playlist-url'], 4096);
  if (fallbackUrl) {
    return { url: fallbackUrl, bitRate: 256000, label: 'AAC 256k' };
  }
  return null;
}

async function fetchAacMediaDescriptor(adamId, forceRefresh = false) {
  const trackCache = readMapCache(STORAGE_TRACK_CACHE);
  const cached = trackCache[adamId];
  if (!forceRefresh && cached && cached.mediaUri && cached.keyUri && cached.kidB64 && (Date.now() - (cached.at || 0)) < 20 * 60 * 1000) {
    return cached;
  }

  const wpDoc = await postWebPlaybackEndpoint(WEB_PLAYBACK_URL, {
    salableAdamId: adamId,
    language: hostLanguage()
  });
  const song = Array.isArray(wpDoc.songList) ? wpDoc.songList[0] : null;
  if (!song) throw fail('unavailable', tr('Apple Music has no playable AAC stream for this song'));
  const selected = selectCencPlaylistAsset(song);
  if (!selected || !selected.url) {
    throw fail('unavailable', tr('Apple Music has no playable AAC stream for this song'));
  }

  const plRes = await fetch(selected.url, { headers: { 'User-Agent': DEFAULT_UA } });
  if (!plRes.ok) throw fail('network', `Failed to fetch Apple HLS playlist (HTTP ${plRes.status})`);
  const plBody = await plRes.text();
  const parsed = parseAacHlsPlaylist(plBody, selected.url);
  const entry = {
    ...parsed,
    keyServerUrl: safeStr(song['hls-key-server-url'], 2048) || WEB_LICENSE_URL,
    songId: safeStr(song.songId, 128) || adamId,
    bitRate: selected.bitRate,
    label: selected.label,
    at: Date.now()
  };
  trackCache[adamId] = entry;
  writeMapCache(STORAGE_TRACK_CACHE, trackCache, MAX_TRACK_URL_CACHE);
  return entry;
}

async function fetchPreviewStream(adamId) {
  const sf = getEffectiveStorefront();
  const doc = await ampRequest('GET', `/v1/catalog/${sf}/songs/${encodeURIComponent(adamId)}`, {
    query: { l: hostLanguage() }
  });
  const song = Array.isArray(doc.data) ? doc.data[0] : null;
  const previews = song && song.attributes && Array.isArray(song.attributes.previews) ? song.attributes.previews : [];
  const url = previews[0] && safeStr(previews[0].url, 2048);
  if (!url) return null;
  return {
    url,
    type: 'm4a',
    codec: 'aac',
    bitRate: 256000,
    quality: 'high',
    label: 'PREVIEW'
  };
}

// ============================================================================
// 9. Exported MyGo Music Plugin API
// ============================================================================

async function hydrateSessionFromToken(mut) {
  const cleanMut = extractMediaUserToken(mut);
  if (!cleanMut) throw fail('signIn', 'Missing media-user-token');
  const tempSession = {
    mediaUserToken: cleanMut,
    storefront: normalizeStorefront(readSetting('storefront')) || 'us',
    name: tr('Apple Music Account'),
    id: 'apple-music-user',
    updatedAt: Date.now()
  };
  storeSet(STORAGE_SESSION, tempSession);

  // Detect storefront & verify token
  let sf = tempSession.storefront;
  try {
    const sfDoc = await ampRequest('GET', '/v1/me/storefront', { auth: true });
    const detected = sfDoc && Array.isArray(sfDoc.data) && sfDoc.data[0] && normalizeStorefront(sfDoc.data[0].id);
    if (detected) sf = detected;
  } catch (err) {
    storeSet(STORAGE_SESSION, null);
    throw err;
  }

  let displayName = tr('Apple Music Account');
  let userId = `am-${sf}`;
  let avatarUrl = '';
  try {
    const accDoc = await ampRequest('GET', '/v1/me/account', {
      query: { meta: 'subscription', l: hostLanguage() },
      auth: true
    });
    const handle = accDoc && accDoc.meta && accDoc.meta.subscription;
    if (handle && handle.active) {
      displayName = `${tr('Apple Music Account')} (${sf.toUpperCase()})`;
    }
  } catch (_) {}

  try {
    const profDoc = await ampRequest('GET', '/v1/me/social/profile', {
      query: { l: hostLanguage() },
      auth: true
    });
    const p = profDoc && Array.isArray(profDoc.data) ? profDoc.data[0] : null;
    if (p) {
      if (p.id) userId = String(p.id);
      if (p.attributes && p.attributes.name) displayName = safeStr(p.attributes.name, 120);
      if (p.attributes && p.attributes.artwork) avatarUrl = formatArtworkUrl(p.attributes.artwork, 300) || '';
    }
  } catch (_) {}

  const finalSess = {
    mediaUserToken: cleanMut,
    storefront: sf,
    id: userId,
    name: displayName,
    avatarUrl,
    updatedAt: Date.now()
  };
  storeSet(STORAGE_SESSION, finalSess);
  return {
    id: finalSess.id,
    name: finalSess.name,
    ...(finalSess.avatarUrl ? { imageUrl: finalSess.avatarUrl } : {})
  };
}

export async function signIn() {
  const manual = extractMediaUserToken(readSetting('mediaUserToken'));
  if (manual) {
    return hydrateSessionFromToken(manual);
  }
  if (typeof host !== 'undefined' && host && typeof host.webSignIn === 'function') {
    const res = await host.webSignIn({
      url: `${MUSIC_WEB_BASE}/`,
      cookiesOf: `${MUSIC_WEB_BASE}/`,
      until: ['media-user-token'],
      userAgent: DEFAULT_UA
    });
    const cookieStr = res && typeof res === 'object' ? String(res.cookie || '') : String(res || '');
    const mut = extractMediaUserToken(cookieStr);
    if (!mut) {
      throw fail('signIn', 'Could not extract media-user-token from Apple Music sign-in');
    }
    return hydrateSessionFromToken(mut);
  }
  throw fail('signIn', tr('Please sign in to Apple Music first'));
}

export async function signOut() {
  storeSet(STORAGE_SESSION, null);
  storeSet(STORAGE_TRACK_CACHE, null);
  try {
    if (typeof host !== 'undefined' && host && host.mediaCache && typeof host.mediaCache.clear === 'function') {
      host.mediaCache.clear();
    }
  } catch (_) {}
}

export async function account() {
  const sess = getSession();
  if (!sess) return null;
  return {
    id: sess.id || 'apple-music-user',
    name: sess.name || tr('Apple Music Account'),
    ...(sess.avatarUrl ? { imageUrl: sess.avatarUrl } : {})
  };
}

export async function setSetting({ key, value }) {
  if (key === 'mediaUserToken') {
    const clean = extractMediaUserToken(value);
    if (clean) {
      try { await hydrateSessionFromToken(clean); } catch (_) {}
    } else {
      storeSet(STORAGE_SESSION, null);
    }
  } else if (key === 'wvdBase64') {
    _cachedWvdRaw = '';
    _cachedWvdDevice = null;
  }
}

export async function home() {
  const sf = getEffectiveStorefront();
  const lang = hostLanguage();
  const sections = [];
  const sess = getSession();

  if (sess) {
    try {
      const rec = await ampRequest('GET', '/v1/me/recommendations', {
        query: { limit: 6, l: lang },
        auth: true
      });
      for (const group of (rec.data || [])) {
        const title = safeStr(group.attributes && group.attributes.title && group.attributes.title.stringForDisplay, 120);
        const rel = group.relationships && group.relationships.contents && Array.isArray(group.relationships.contents.data)
          ? group.relationships.contents.data
          : [];
        const albums = [];
        const playlists = [];
        const stations = [];
        for (const it of rel) {
          if (it.type === 'albums' || it.type === 'library-albums') {
            const a = mapAlbum(it);
            if (a) albums.push(a);
          } else if (it.type === 'playlists' || it.type === 'library-playlists') {
            const p = mapPlaylist(it);
            if (p) playlists.push(p);
          } else if (it.type === 'stations') {
            const s = mapStation(it);
            if (s) stations.push(s);
          }
        }
        if (playlists.length > 0) sections.push({ title: title || tr('Made For You'), playlists });
        else if (albums.length > 0) sections.push({ title: title || tr('Made For You'), albums });
        else if (stations.length > 0) sections.push({ title: title || tr('Made For You'), stations });
      }
    } catch (_) {}

    try {
      const recentTracks = await recent();
      if (recentTracks.length > 0) {
        sections.push({ title: tr('Recently Played'), tracks: recentTracks.slice(0, 12) });
      }
    } catch (_) {}
  }

  try {
    const chartDoc = await ampRequest('GET', `/v1/catalog/${sf}/charts`, {
      query: { types: 'songs,albums,playlists', limit: 15, l: lang }
    });
    const res = chartDoc.results || {};
    const songs = res.songs && res.songs[0] && Array.isArray(res.songs[0].data)
      ? res.songs[0].data.map(mapSong).filter(Boolean)
      : [];
    const albums = res.albums && res.albums[0] && Array.isArray(res.albums[0].data)
      ? res.albums[0].data.map(mapAlbum).filter(Boolean)
      : [];
    const pls = res.playlists && res.playlists[0] && Array.isArray(res.playlists[0].data)
      ? res.playlists[0].data.map(mapPlaylist).filter(Boolean)
      : [];
    if (songs.length > 0) sections.push({ title: tr('Top Songs'), tracks: songs });
    if (albums.length > 0) sections.push({ title: tr('Top Albums'), albums });
    if (pls.length > 0) sections.push({ title: tr('Top Playlists'), playlists: pls });
  } catch (err) {
    if (sections.length === 0) throw err;
  }

  return { sections };
}

export async function browse({ page: pageId } = {}) {
  const id = safeStr(pageId, 80);
  const sf = getEffectiveStorefront();
  const lang = hostLanguage();
  if (id === 'charts') {
    const chartDoc = await ampRequest('GET', `/v1/catalog/${sf}/charts`, {
      query: { types: 'songs,albums,playlists', limit: 30, l: lang }
    });
    const res = chartDoc.results || {};
    const sections = [];
    const songs = res.songs && res.songs[0] ? (res.songs[0].data || []).map(mapSong).filter(Boolean) : [];
    const albums = res.albums && res.albums[0] ? (res.albums[0].data || []).map(mapAlbum).filter(Boolean) : [];
    const pls = res.playlists && res.playlists[0] ? (res.playlists[0].data || []).map(mapPlaylist).filter(Boolean) : [];
    if (songs.length > 0) sections.push({ title: tr('Top Songs'), tracks: songs });
    if (albums.length > 0) sections.push({ title: tr('Top Albums'), albums });
    if (pls.length > 0) sections.push({ title: tr('Top Playlists'), playlists: pls });
    return { title: tr('Charts'), sections };
  }
  if (id === 'recentlyAdded') {
    const doc = await ampRequest('GET', '/v1/me/library/recently-added', {
      query: { limit: 25, l: lang },
      auth: true
    });
    const albums = [];
    const pls = [];
    for (const item of (doc.data || [])) {
      if (item.type === 'library-albums' || item.type === 'albums') {
        const a = mapAlbum(item);
        if (a) albums.push(a);
      } else if (item.type === 'library-playlists' || item.type === 'playlists') {
        const p = mapPlaylist(item);
        if (p) pls.push(p);
      }
    }
    const sections = [];
    if (albums.length > 0) sections.push({ title: tr('Recently Added'), albums });
    if (pls.length > 0) sections.push({ title: tr('Top Playlists'), playlists: pls });
    return { title: tr('Recently Added'), sections };
  }
  return { title: id, sections: [] };
}

export async function search({ query, kind, type, offset = 0 } = {}) {
  const q = safeStr(query, 200);
  const empty = { tracks: [], albums: [], artists: [], playlists: [], shows: [], more: false };
  if (!q) return empty;
  const sf = getEffectiveStorefront();
  const limit = 25;
  const off = Math.max(0, Number(offset) || 0);
  const reqKind = kind || type || 'tracks';
  const typeMap = {
    tracks: 'songs',
    albums: 'albums',
    artists: 'artists',
    playlists: 'playlists'
  };
  const amType = typeMap[reqKind] || 'songs';
  const doc = await ampRequest('GET', `/v1/catalog/${sf}/search`, {
    query: { term: q, types: amType, limit, offset: off, l: hostLanguage() }
  });
  const bucket = doc.results && doc.results[amType] ? doc.results[amType] : {};
  const raw = Array.isArray(bucket.data) ? bucket.data : [];
  const res = { tracks: [], albums: [], artists: [], playlists: [], shows: [], more: Boolean(bucket.next) };
  if (amType === 'songs') res.tracks = raw.map(mapSong).filter(Boolean);
  else if (amType === 'albums') res.albums = raw.map(mapAlbum).filter(Boolean);
  else if (amType === 'artists') res.artists = raw.map(mapArtist).filter(Boolean);
  else if (amType === 'playlists') res.playlists = raw.map(mapPlaylist).filter(Boolean);
  return res;
}

async function fetchAllTracksFromRel(tracksRel, auth, maxPages = 10) {
  const raw = Array.isArray(tracksRel && tracksRel.data) ? [...tracksRel.data] : [];
  let nextPath = tracksRel && typeof tracksRel.next === 'string' ? tracksRel.next : '';
  let pages = 1;
  while (nextPath && pages < maxPages) {
    try {
      const nextDoc = await ampRequest('GET', nextPath, {
        query: { l: hostLanguage() },
        auth
      });
      if (Array.isArray(nextDoc.data) && nextDoc.data.length > 0) {
        raw.push(...nextDoc.data);
      }
      nextPath = typeof nextDoc.next === 'string' ? nextDoc.next : '';
      pages++;
    } catch (_) {
      break;
    }
  }
  return raw.map(mapSong).filter(Boolean);
}

export async function album({ id }) {
  const sf = getEffectiveStorefront();
  const isLib = String(id).startsWith('l.');
  const path = isLib
    ? `/v1/me/library/albums/${encodeURIComponent(id)}`
    : `/v1/catalog/${sf}/albums/${encodeURIComponent(id)}`;
  const doc = await ampRequest('GET', path, {
    query: { include: 'tracks,artists', l: hostLanguage() },
    auth: isLib
  });
  const item = Array.isArray(doc.data) ? doc.data[0] : null;
  if (!item) throw fail('unavailable', 'Album not found');
  const mapped = mapAlbum(item);
  const tracksRel = item.relationships && item.relationships.tracks ? item.relationships.tracks : {};
  const tracks = await fetchAllTracksFromRel(tracksRel, isLib);
  return { album: mapped, tracks };
}

export async function artist({ id }) {
  const sf = getEffectiveStorefront();
  const doc = await ampRequest('GET', `/v1/catalog/${sf}/artists/${encodeURIComponent(id)}`, {
    query: { views: 'top-songs,featured-albums,full-albums', include: 'albums', l: hostLanguage() }
  });
  const item = Array.isArray(doc.data) ? doc.data[0] : null;
  if (!item) throw fail('unavailable', 'Artist not found');
  const mapped = mapArtist(item);
  const views = item.views || {};
  const topRaw = views['top-songs'] && Array.isArray(views['top-songs'].data) ? views['top-songs'].data : [];
  const albumRaw = (views['full-albums'] && Array.isArray(views['full-albums'].data) && views['full-albums'].data) ||
    (views['featured-albums'] && Array.isArray(views['featured-albums'].data) && views['featured-albums'].data) ||
    (item.relationships && item.relationships.albums && item.relationships.albums.data) || [];
  return {
    artist: mapped,
    tracks: topRaw.map(mapSong).filter(Boolean),
    albums: albumRaw.map(mapAlbum).filter(Boolean)
  };
}

export async function playlist({ id }) {
  const sf = getEffectiveStorefront();
  const isLib = String(id).startsWith('p.');
  const path = isLib
    ? `/v1/me/library/playlists/${encodeURIComponent(id)}`
    : `/v1/catalog/${sf}/playlists/${encodeURIComponent(id)}`;
  const doc = await ampRequest('GET', path, {
    query: { include: 'tracks', l: hostLanguage(), ...(isLib ? { 'extend[library-playlists]': 'tags' } : {}) },
    auth: isLib
  });
  const item = Array.isArray(doc.data) ? doc.data[0] : null;
  if (!item) throw fail('unavailable', 'Playlist not found');
  const mapped = mapPlaylist(item);
  const tracksRel = item.relationships && item.relationships.tracks ? item.relationships.tracks : {};
  const tracks = await fetchAllTracksFromRel(tracksRel, isLib);
  return { ...mapped, tracks };
}

export async function playlists() {
  const doc = await ampRequest('GET', '/v1/me/library/playlists', {
    query: { limit: 100, l: hostLanguage(), 'extend[library-playlists]': 'tags' },
    auth: true
  });
  return (doc.data || []).map(mapPlaylist).filter(Boolean);
}

export async function createPlaylist({ name }) {
  const doc = await ampRequest('POST', '/v1/me/library/playlists', {
    body: { attributes: { name: safeStr(name, 200) || 'New Playlist' } },
    auth: true
  });
  const item = Array.isArray(doc.data) ? doc.data[0] : null;
  if (item) {
    const mapped = mapPlaylist(item);
    return { ...mapped, mine: true };
  }
  return { id: '', name: safeStr(name, 200) || 'New Playlist', mine: true };
}

export async function deletePlaylist({ id }) {
  await ampRequest('DELETE', `/v1/me/library/playlists/${encodeURIComponent(id)}`, { auth: true });
}

export async function addToPlaylist({ id, playlistId, trackIds }) {
  const targetId = id || playlistId;
  const data = (Array.isArray(trackIds) ? trackIds : []).map((tid) => ({
    id: String(tid),
    type: String(tid).startsWith('i.') ? 'library-songs' : 'songs'
  }));
  if (!targetId || data.length === 0) return;
  await ampRequest('POST', `/v1/me/library/playlists/${encodeURIComponent(targetId)}/tracks`, {
    body: { data },
    auth: true
  });
}

export async function removeFromPlaylist({ id, playlistId, trackIds }) {
  const targetId = id || playlistId;
  const rawIds = (Array.isArray(trackIds) ? trackIds : []).map((x) => String(x)).filter(Boolean);
  if (!targetId || rawIds.length === 0) return;

  const libIds = [];
  const needLookup = new Set();
  for (const tid of rawIds) {
    if (tid.startsWith('i.')) libIds.push(tid);
    else needLookup.add(tid);
  }

  // Resolve numeric catalog IDs to the playlist's i.* library-song IDs required by DELETE
  if (needLookup.size > 0) {
    let nextPath = `/v1/me/library/playlists/${encodeURIComponent(targetId)}/tracks`;
    let pages = 0;
    while (nextPath && pages < 10 && needLookup.size > 0) {
      const doc = await ampRequest('GET', nextPath, {
        query: pages === 0 ? { limit: 100, l: hostLanguage() } : { l: hostLanguage() },
        auth: true
      });
      for (const item of (doc.data || [])) {
        if (!item || !item.id) continue;
        const attr = item.attributes || {};
        const catId = String((attr.playParams && attr.playParams.catalogId) || '');
        if (catId && needLookup.has(catId)) {
          libIds.push(String(item.id));
        }
      }
      nextPath = typeof doc.next === 'string' ? doc.next : '';
      pages++;
    }
  }

  const finalIds = libIds.length > 0 ? libIds : rawIds;
  await ampRequest('DELETE', `/v1/me/library/playlists/${encodeURIComponent(targetId)}/tracks`, {
    query: { 'ids[library-songs]': finalIds.join(','), mode: 'all' },
    auth: true
  });
}

export async function savedAlbums({ offset = 0 } = {}) {
  const off = Math.max(0, Number(offset) || 0);
  const doc = await ampRequest('GET', '/v1/me/library/albums', {
    query: { limit: 50, offset: off, l: hostLanguage() },
    auth: true
  });
  return {
    albums: (doc.data || []).map(mapAlbum).filter(Boolean),
    more: Boolean(doc.next)
  };
}

async function resolveLibraryAlbumId(id) {
  const s = String(id || '').trim();
  if (!s || s.startsWith('l.')) return s;
  const sf = getEffectiveStorefront();
  try {
    const doc = await ampRequest('GET', `/v1/catalog/${sf}/albums/${encodeURIComponent(s)}/library`, {
      query: { l: hostLanguage() },
      auth: true
    });
    const lib = Array.isArray(doc.data) ? doc.data[0] : null;
    if (lib && lib.id) return String(lib.id);
  } catch (_) {}
  try {
    const doc = await ampRequest('GET', '/v1/me/library/albums', {
      query: { limit: 100, l: hostLanguage() },
      auth: true
    });
    for (const item of (doc.data || [])) {
      const catId = String((item && item.attributes && item.attributes.playParams && item.attributes.playParams.catalogId) || '');
      if (catId === s && item.id) return String(item.id);
    }
  } catch (_) {}
  return s;
}

export async function saveAlbum({ id, on, saved }) {
  const want = on !== undefined ? Boolean(on) : Boolean(saved);
  if (want) {
    await ampRequest('POST', '/v1/me/library', {
      query: { 'ids[albums]': String(id) },
      auth: true
    });
  } else {
    const libId = await resolveLibraryAlbumId(id);
    await ampRequest('DELETE', `/v1/me/library/albums/${encodeURIComponent(libId)}`, { auth: true });
  }
}

async function findFavoritedPlaylistId() {
  try {
    const doc = await ampRequest('GET', '/v1/me/library/playlists', {
      query: { limit: 100, l: hostLanguage(), 'extend[library-playlists]': 'tags' },
      auth: true
    });
    for (const pl of (doc.data || [])) {
      const tags = pl && pl.attributes && pl.attributes.tags;
      if (Array.isArray(tags) && tags.includes('favorited') && pl.id) {
        return String(pl.id);
      }
    }
  } catch (_) {}
  return '';
}

export async function liked({ offset = 0 } = {}) {
  const off = Math.max(0, Number(offset) || 0);
  const favPlId = await findFavoritedPlaylistId();
  if (favPlId) {
    try {
      const doc = await ampRequest('GET', `/v1/me/library/playlists/${encodeURIComponent(favPlId)}/tracks`, {
        query: { limit: 50, offset: off, l: hostLanguage() },
        auth: true
      });
      return {
        tracks: (doc.data || []).map(mapSong).filter(Boolean),
        more: Boolean(doc.next)
      };
    } catch (err) {
      if (err && err.code === 'signIn') throw err;
      // AMP API returns HTTP 404 (code 40402) when the user's favorited playlist exists but is currently empty
      return { tracks: [], more: false };
    }
  }
  const doc = await ampRequest('GET', '/v1/me/library/songs', {
    query: { limit: 50, offset: off, l: hostLanguage() },
    auth: true
  });
  return {
    tracks: (doc.data || []).map(mapSong).filter(Boolean),
    more: Boolean(doc.next)
  };
}

export async function isLiked({ ids }) {
  const sess = getSession();
  const list = Array.isArray(ids) ? ids.map((x) => String(x)).filter((x) => /^\d+$/.test(x)) : [];
  if (!sess || list.length === 0) return {};
  const result = {};
  for (let i = 0; i < list.length; i += 25) {
    const batch = list.slice(i, i + 25);
    try {
      const doc = await ampRequest('GET', '/v1/me/ratings/songs', {
        query: { ids: batch.join(',') },
        auth: true
      });
      for (const r of (doc.data || [])) {
        if (r && r.id && r.attributes && Number(r.attributes.value) === 1) {
          result[String(r.id)] = true;
        }
      }
    } catch (_) {}
  }
  return result;
}

export async function like({ id, on, liked: isFav }) {
  const want = on !== undefined ? Boolean(on) : Boolean(isFav);
  const adamId = await resolveCatalogAdamId(id);
  if (want) {
    await ampRequest('POST', '/v1/me/favorites', {
      query: { 'ids[songs]': adamId },
      auth: true
    });
    await ampRequest('PUT', `/v1/me/ratings/songs/${encodeURIComponent(adamId)}`, {
      body: { type: 'rating', attributes: { value: 1 } },
      auth: true
    }).catch(() => {});
  } else {
    await ampRequest('DELETE', '/v1/me/favorites', {
      query: { 'ids[songs]': adamId },
      auth: true
    });
    await ampRequest('DELETE', `/v1/me/ratings/songs/${encodeURIComponent(adamId)}`, { auth: true }).catch(() => {});
  }
}

export async function recent() {
  const doc = await ampRequest('GET', '/v1/me/recent/played/tracks', {
    query: { limit: 30, l: hostLanguage() },
    auth: true
  });
  return (doc.data || []).map(mapSong).filter(Boolean);
}

export async function stations() {
  const sess = getSession();
  const out = [];
  if (sess) {
    try {
      const doc = await ampRequest('GET', '/v1/me/recent/radio-stations', {
        query: { limit: 20, l: hostLanguage() },
        auth: true
      });
      for (const st of (doc.data || [])) {
        const m = mapStation(st);
        if (m) out.push(m);
      }
    } catch (_) {}
  }
  if (out.length === 0) {
    const sf = getEffectiveStorefront();
    try {
      const doc = await ampRequest('GET', `/v1/catalog/${sf}/stations`, {
        query: { 'filter[featured]': 'apple-music-live-radio', l: hostLanguage() }
      });
      for (const st of (doc.data || [])) {
        const m = mapStation(st);
        if (m) out.push(m);
      }
    } catch (_) {}
  }
  return out;
}

export async function stationNext({ id }) {
  const sf = getEffectiveStorefront();
  const doc = await ampRequest('POST', `/v1/me/stations/next-tracks/${encodeURIComponent(id)}`, {
    query: { l: hostLanguage() },
    auth: true
  }).catch(() => ampRequest('GET', `/v1/catalog/${sf}/stations/${encodeURIComponent(id)}`, { query: { l: hostLanguage() } }));
  return (doc.data || []).filter((x) => x && (x.type === 'songs' || x.type === 'library-songs')).map(mapSong).filter(Boolean);
}

export async function lyrics({ id, track }) {
  const adamId = await resolveCatalogAdamId(id);
  const sf = getEffectiveStorefront();
  const lang = hostLanguage();
  const sess = getSession();

  if (sess && /^\d+$/.test(adamId)) {
    for (const ep of ['syllable-lyrics', 'lyrics']) {
      try {
        const doc = await ampRequest('GET', `/v1/catalog/${sf}/songs/${encodeURIComponent(adamId)}/${ep}`, {
          query: { l: lang, 'l[lyrics]': lang, 'l[script]': 'en-Latn' },
          auth: true
        });
        const ttml = doc && Array.isArray(doc.data) && doc.data[0] && doc.data[0].attributes && doc.data[0].attributes.ttml;
        if (typeof ttml === 'string' && ttml.trim().length > 0) {
          const parsed = parseAppleTTML(ttml);
          if (parsed && parsed.lines.length > 0) return parsed;
        }
      } catch (_) {}
    }
  }

  // Fallback to LRCLIB when signed out or track has no Apple TTML lyrics
  let meta = track && track.name ? track : null;
  if (!meta && /^\d+$/.test(adamId)) {
    try {
      const songDoc = await ampRequest('GET', `/v1/catalog/${sf}/songs/${encodeURIComponent(adamId)}`, {
        query: { l: lang }
      });
      const songItem = Array.isArray(songDoc.data) ? songDoc.data[0] : null;
      if (songItem) meta = mapSong(songItem);
    } catch (_) {}
  }
  if (meta && meta.name) {
    try {
      const artistName = Array.isArray(meta.artists) && meta.artists[0] ? meta.artists[0].name : '';
      const usp = new URLSearchParams({
        track_name: meta.name,
        artist_name: artistName
      });
      if (meta.album && meta.album.name) usp.set('album_name', meta.album.name);
      if (meta.duration > 0) usp.set('duration', String(Math.round(meta.duration / 1000)));
      const res = await fetch(`${LRCLIB_API_URL}?${usp.toString()}`, { headers: { 'User-Agent': DEFAULT_UA } });
      if (res.ok) {
        const j = await res.json();
        if (j && typeof j.syncedLyrics === 'string' && j.syncedLyrics.trim()) {
          return { lrc: j.syncedLyrics };
        }
        if (j && typeof j.plainLyrics === 'string' && j.plainLyrics.trim()) {
          return { lrc: j.plainLyrics };
        }
      }
    } catch (_) {}
  }
  return {};
}

export async function stream({ id }) {
  const adamId = await resolveCatalogAdamId(id);
  const sess = getSession();
  const allowPreview = readSetting('previewFallback') === 'true' || readSetting('previewFallback') === '1';

  if (!sess) {
    if (allowPreview && /^\d+$/.test(adamId)) {
      const preview = await fetchPreviewStream(adamId);
      if (preview) return preview;
    }
    throw fail('signIn', tr('Please sign in to Apple Music first'));
  }

  if (!/^\d+$/.test(adamId)) {
    throw fail('unavailable', tr('Apple Music has no playable AAC stream for this song'));
  }

  const cacheKey = `apple-aac256:${adamId}`;
  const hasMediaCache = typeof host !== 'undefined' && host && host.mediaCache &&
    typeof host.mediaCache.path === 'function' && typeof host.mediaCache.write === 'function';

  if (hasMediaCache) {
    const cachedUrl = host.mediaCache.path(cacheKey, 'm4a');
    if (cachedUrl) {
      return {
        url: cachedUrl,
        type: 'm4a',
        codec: 'aac',
        bitRate: 256000,
        quality: 'high',
        label: 'AAC 256k'
      };
    }
  } else {
    if (allowPreview) {
      const preview = await fetchPreviewStream(adamId);
      if (preview) return preview;
    }
    throw fail('unsupported', tr('Host mediaCache is required to play decrypted Apple Music streams'));
  }

  // Resolve HLS manifest + Widevine content key + download + CENC AES-128-CTR decrypt
  let lastErr = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const media = await fetchAacMediaDescriptor(adamId, attempt > 0);
      const contentKey = await acquireWidevineContentKey(adamId, media);
      const fetchBytes = async (u) => {
        const r = await fetch(u, { headers: { 'User-Agent': DEFAULT_UA } });
        if (!r.ok) {
          const e = fail('network', `Failed to download Apple Music AAC stream (HTTP ${r.status})`);
          e.httpStatus = r.status;
          throw e;
        }
        if (typeof r.bytes === 'function') {
          return await r.bytes();
        }
        return new Uint8Array(await r.arrayBuffer());
      };

      let rawBytes;
      if (media.isMultiSegment && Array.isArray(media.segments) && media.segments.length > 0) {
        const parts = [];
        if (media.mediaUri && media.mediaUri !== media.segments[0]) {
          parts.push(await fetchBytes(media.mediaUri));
        }
        for (const segUrl of media.segments) {
          parts.push(await fetchBytes(segUrl));
        }
        rawBytes = concatBytes(...parts);
      } else {
        rawBytes = await fetchBytes(media.mediaUri);
      }

      const decrypted = decryptCencMp4(rawBytes, contentKey, media.duration);
      const localFileUrl = host.mediaCache.write(cacheKey, decrypted, 'm4a');
      if (!localFileUrl) {
        throw fail('unavailable', 'Failed to persist decrypted audio file');
      }
      logInfo(`Decrypted Apple Music AAC256 track ${adamId} (${decrypted.length} bytes)`);
      return {
        url: localFileUrl,
        type: 'm4a',
        codec: 'aac',
        bitRate: Number(media.bitRate) || 256000,
        quality: 'high',
        label: media.label || 'AAC 256k'
      };
    } catch (err) {
      lastErr = err;
      if (err && err.code === 'signIn') throw err;
      if (attempt === 0 && err && (err.httpStatus === 403 || err.httpStatus === 404 || err.httpStatus === 410)) {
        continue;
      }
    }
  }

  if (allowPreview) {
    const preview = await fetchPreviewStream(adamId);
    if (preview) return preview;
  }
  throw lastErr || fail('unavailable', tr('Apple Music has no playable AAC stream for this song'));
}

// Export internal primitives for thorough Node.js unit testing (ignored by MyGo/Molly host)
export const __internal = {
  sha1Pure,
  sha256Pure,
  hmacSha256,
  aes128ExpandKey,
  aes128EncryptBlock,
  aes128CbcDecryptPkcs7,
  aes128Cmac,
  aes128CtrXor,
  parseRsaPrivateKeyDer,
  rsaPssSignSha1,
  rsaOaepDecryptSha1,
  encodeProto,
  decodeProto,
  parseWvdV2,
  extractWidevineKid16,
  createWidevineSession,
  deriveWidevineKeys,
  parseWidevineLicense,
  decryptCencMp4,
  parseAacHlsPlaylist,
  selectCencPlaylistAsset,
  parseAppleTTML,
  extractDeveloperJwtFromJs,
  extractMediaUserToken
};
