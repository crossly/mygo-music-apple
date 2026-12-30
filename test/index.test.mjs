import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const storage = new Map();
const settings = new Map();
const mediaFiles = new Map();
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mygo-apple-test-'));

let fetchHandler = async () => new Response('{}', { status: 200 });
let webSignInHandler = async () => ({ cookie: '' });

globalThis.fetch = async (url, init) => fetchHandler(String(url), init || {});
globalThis.host = {
  platform: 'harmonyos',
  arch: 'arm64',
  language: () => 'zh-CN',
  t: (k) => k,
  log: () => {},
  storage: {
    get: (k) => storage.get(k),
    set: (k, v) => (v === undefined ? storage.delete(k) : storage.set(k, v)),
    remove: (k) => storage.delete(k)
  },
  setting: (k) => settings.get(k) || '',
  webSignIn: async (opts) => webSignInHandler(opts),
  mediaCache: {
    path: (key, ext = 'm4a') => mediaFiles.get(`${key}.${ext}`) || null,
    write: (key, data, ext = 'm4a') => {
      const p = path.join(tempDir, `${Buffer.from(key).toString('hex').slice(0, 24)}.${ext}`);
      fs.writeFileSync(p, Buffer.from(data));
      const url = `file://${p}`;
      mediaFiles.set(`${key}.${ext}`, url);
      return url;
    },
    remove: (key, ext = 'm4a') => mediaFiles.delete(`${key}.${ext}`),
    clear: () => mediaFiles.clear()
  }
};

const plugin = await import('../index.js');
const { __internal } = plugin;

function resetMocks() {
  storage.clear();
  settings.clear();
  mediaFiles.clear();
}

function makeBox(type, ...parts) {
  const bufs = parts.map((p) => Buffer.from(p));
  const total = 8 + bufs.reduce((s, b) => s + b.length, 0);
  const out = Buffer.alloc(total);
  out.writeUInt32BE(total, 0);
  out.write(type, 4, 4, 'ascii');
  let off = 8;
  for (const b of bufs) {
    b.copy(out, off);
    off += b.length;
  }
  return out;
}

function buildEncryptedSampleFmp4({ contentKey, sample1Plain, sample2Plain, iv1, iv2 }) {
  // Encrypt sample1 (full-sample CTR) and sample2 (subsample: 6 bytes clear + rest encrypted)
  const ctr1 = Buffer.concat([iv1, Buffer.alloc(8)]);
  const c1 = crypto.createCipheriv('aes-128-ctr', contentKey, ctr1);
  const sample1Enc = Buffer.concat([c1.update(sample1Plain), c1.final()]);

  const ctr2 = Buffer.concat([iv2, Buffer.alloc(8)]);
  const c2 = crypto.createCipheriv('aes-128-ctr', contentKey, ctr2);
  const s2Clear = sample2Plain.subarray(0, 6);
  const s2Prot = Buffer.concat([c2.update(sample2Plain.subarray(6)), c2.final()]);
  const sample2Enc = Buffer.concat([s2Clear, s2Prot]);

  const ftyp = makeBox('ftyp', Buffer.from('isom\x00\x00\x02\x00isommp41', 'binary'));
  const mvhdPayload = Buffer.alloc(100);
  mvhdPayload.writeUInt32BE(1000, 12); // timescale
  mvhdPayload.writeUInt32BE(0, 16); // duration = 0 (to verify patching!)
  const mvhd = makeBox('mvhd', mvhdPayload);

  const tkhdPayload = Buffer.alloc(84);
  tkhdPayload.writeUInt32BE(1, 12); // trackId
  tkhdPayload.writeUInt32BE(0, 20); // duration = 0
  const tkhd = makeBox('tkhd', tkhdPayload);

  const mdhdPayload = Buffer.alloc(24);
  mdhdPayload.writeUInt32BE(44100, 12);
  mdhdPayload.writeUInt32BE(0, 16);
  const mdhd = makeBox('mdhd', mdhdPayload);

  const frma = makeBox('frma', Buffer.from('mp4a', 'ascii'));
  const tencPayload = Buffer.alloc(24);
  tencPayload[6] = 1; // isProtected
  tencPayload[7] = 8; // defaultPerSampleIVSize = 8
  Buffer.from('00112233445566778899aabbccddeeff', 'hex').copy(tencPayload, 8);
  const tenc = makeBox('tenc', tencPayload);
  const schi = makeBox('schi', tenc);
  const sinf = makeBox('sinf', frma, schi);
  const esds = makeBox('esds', Buffer.from([0, 0, 0, 0, 0x03, 0x01, 0x00]));
  const enca = makeBox('enca', Buffer.alloc(28), esds, sinf);
  const stsdHeader = Buffer.alloc(8);
  stsdHeader.writeUInt32BE(1, 4);
  const stsd = makeBox('stsd', stsdHeader, enca);
  const stbl = makeBox('stbl', stsd);
  const minf = makeBox('minf', stbl);
  const mdia = makeBox('mdia', mdhd, minf);
  const trak = makeBox('trak', tkhd, mdia);
  const pssh = makeBox('pssh', Buffer.alloc(24));
  const moov = makeBox('moov', mvhd, trak, pssh);
  const sidx = makeBox('sidx', Buffer.alloc(32));

  // Build moof with tfhd + trun + senc(with subsamples) + saiz + saio
  const tfhdPayload = Buffer.alloc(8);
  tfhdPayload.writeUInt32BE(0x020000, 0); // default-base-is-moof
  tfhdPayload.writeUInt32BE(1, 4);
  const tfhd = makeBox('tfhd', tfhdPayload);

  // senc flags=0x02 (subsamples)
  const sencParts = [];
  const sencHdr = Buffer.alloc(8);
  sencHdr.writeUInt32BE(0x02, 0);
  sencHdr.writeUInt32BE(2, 4);
  sencParts.push(sencHdr);
  // entry 1: iv1 + 1 subsample (0 clear, full protected)
  const sub1 = Buffer.alloc(8);
  sub1.writeUInt16BE(1, 0);
  sub1.writeUInt16BE(0, 2);
  sub1.writeUInt32BE(sample1Enc.length, 4);
  sencParts.push(iv1, sub1);
  // entry 2: iv2 + 1 subsample (6 clear, rest protected)
  const sub2 = Buffer.alloc(8);
  sub2.writeUInt16BE(1, 0);
  sub2.writeUInt16BE(6, 2);
  sub2.writeUInt32BE(sample2Enc.length - 6, 4);
  sencParts.push(iv2, sub2);
  const senc = makeBox('senc', ...sencParts);
  const saiz = makeBox('saiz', Buffer.alloc(12));
  const saio = makeBox('saio', Buffer.alloc(16));

  // trun with data_offset(0x01) + sample_size(0x200)
  const trunPayload = Buffer.alloc(8 + 4 + 8);
  trunPayload.writeUInt32BE(0x000201, 0);
  trunPayload.writeUInt32BE(2, 4);
  trunPayload.writeInt32BE(0, 8); // placeholder data_offset
  trunPayload.writeUInt32BE(sample1Enc.length, 12);
  trunPayload.writeUInt32BE(sample2Enc.length, 16);
  const trun = makeBox('trun', trunPayload);

  const mfhd = makeBox('mfhd', Buffer.alloc(8));
  const traf = makeBox('traf', tfhd, trun, senc, saiz, saio);
  const moof = makeBox('moof', mfhd, traf);

  // Patch trun data_offset to point right to mdat payload (moof.length + 8)
  const trunIdx = moof.indexOf(Buffer.from('trun', 'ascii'));
  moof.writeInt32BE(moof.length + 8, trunIdx + 4 + 8);

  const mdat = makeBox('mdat', sample1Enc, sample2Enc);
  return new Uint8Array(Buffer.concat([ftyp, moov, sidx, moof, mdat]));
}

test('pure-JS SHA-1, SHA-256, HMAC-SHA256, AES-CMAC (RFC 4493), AES-CBC, and AES-CTR match node:crypto', () => {
  const msg = new TextEncoder().encode('Molly Music Apple Music Pure JS Test Vector 2026!');
  assert.deepEqual(
    Buffer.from(__internal.sha1Pure(msg)),
    crypto.createHash('sha1').update(msg).digest()
  );
  assert.deepEqual(
    Buffer.from(__internal.sha256Pure(msg)),
    crypto.createHash('sha256').update(msg).digest()
  );
  const key = Buffer.from('2b7e151628aed2a6abf7158809cf4f3c', 'hex');
  assert.deepEqual(
    Buffer.from(__internal.hmacSha256(key, msg)),
    crypto.createHmac('sha256', key).update(msg).digest()
  );

  // RFC 4493 AES-128-CMAC official test vectors
  assert.equal(
    Buffer.from(__internal.aes128Cmac(key, new Uint8Array(0))).toString('hex'),
    'bb1d6929e95937287fa37d129b756746'
  );
  const rfcMsg16 = Buffer.from('6bc1bee22e409f96e93d7e117393172a', 'hex');
  assert.equal(
    Buffer.from(__internal.aes128Cmac(key, rfcMsg16)).toString('hex'),
    '070a16b46b4d4144f79bdd9dd04a287c'
  );

  // AES-128-CBC PKCS#7 decrypt
  const iv = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  const cbcEnc = crypto.createCipheriv('aes-128-cbc', key, iv);
  const cbcCt = Buffer.concat([cbcEnc.update(msg), cbcEnc.final()]);
  assert.deepEqual(Buffer.from(__internal.aes128CbcDecryptPkcs7(key, iv, cbcCt)), Buffer.from(msg));

  // AES-128-CTR multi-block XOR parity
  const ctrIv = Buffer.from('aabbccddeeff00110000000000000000', 'hex');
  const bigPlain = crypto.randomBytes(4099);
  const ctrEnc = crypto.createCipheriv('aes-128-ctr', key, ctrIv);
  const ctrCt = Buffer.concat([ctrEnc.update(bigPlain), ctrEnc.final()]);
  const rk = __internal.aes128ExpandKey(key);
  const work = new Uint8Array(ctrCt);
  __internal.aes128CtrXor(rk, new Uint8Array(ctrIv), work, 0, work.length, 0);
  assert.deepEqual(Buffer.from(work), bigPlain);
});

test('Widevine L3 CDM challenge (RSA-PSS-SHA1) and license verification/decryption (RSA-OAEP + AES-CMAC + HMAC + AES-CBC) round-trip cleanly', () => {
  const kid = Buffer.from('0123456789abcdef0123456789abcdef', 'hex');
  const session = __internal.createWidevineSession(kid);
  assert.ok(session.challenge.length > 256);

  // Verify challenge RSA-PSS-SHA1 signature using node:crypto public key derived from WVD private key
  const privKeyObj = crypto.createPrivateKey({ key: Buffer.from(session.device.keyDer), format: 'der', type: 'pkcs1' });
  const pubKeyObj = crypto.createPublicKey(privKeyObj);
  const signedMsg = __internal.decodeProto(session.challenge);
  assert.equal(signedMsg.num(1), 1); // LICENSE_REQUEST
  const sigValid = crypto.verify(
    'sha1',
    Buffer.from(signedMsg.bytes(2)),
    { key: pubKeyObj, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 20 },
    Buffer.from(signedMsg.bytes(3))
  );
  assert.equal(sigValid, true, 'Widevine challenge RSA-PSS-SHA1 signature must verify against device public key');

  // Craft a real Widevine LICENSE response encrypted with RSA-OAEP-SHA1 + signed with HMAC-SHA256
  const sessionKey = crypto.randomBytes(16);
  const contentKey = Buffer.from('deadbeefcafebabe0011223344556677', 'hex');
  const keyIv = crypto.randomBytes(16);
  const { encKey, authKey } = __internal.deriveWidevineKeys(sessionKey, session.request);

  const encCipher = crypto.createCipheriv('aes-128-cbc', encKey, keyIv);
  const encKeyBytes = Buffer.concat([encCipher.update(contentKey), encCipher.final()]);
  const keyContainer = __internal.encodeProto([
    [1, kid],
    [2, keyIv],
    [3, encKeyBytes],
    [4, 2] // KeyTypeContent
  ]);
  const licenseBody = __internal.encodeProto([[3, keyContainer]]);
  const mac = crypto.createHmac('sha256', authKey).update(licenseBody).digest();
  const sessionKeyCipher = crypto.publicEncrypt(
    { key: pubKeyObj, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' },
    sessionKey
  );
  const licenseResp = __internal.encodeProto([
    [1, 2], // LICENSE
    [2, licenseBody],
    [3, new Uint8Array(mac)],
    [4, new Uint8Array(sessionKeyCipher)]
  ]);

  const parsedKeys = __internal.parseWidevineLicense(session, licenseResp);
  assert.equal(parsedKeys.length, 1);
  assert.equal(parsedKeys[0].type, 2);
  assert.deepEqual(Buffer.from(parsedKeys[0].kid), kid);
  assert.deepEqual(Buffer.from(parsedKeys[0].key), contentKey);
});

test('ISO BMFF fMP4 CENC decrypter strips enca/sinf/pssh/senc/sidx, patches duration & trun offset, and decrypts full + subsample samples bit-for-bit', () => {
  const contentKey = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const sample1Plain = crypto.randomBytes(512);
  const sample2Plain = crypto.randomBytes(333);
  const iv1 = Buffer.from('0102030405060708', 'hex');
  const iv2 = Buffer.from('1112131415161718', 'hex');

  const encMp4 = buildEncryptedSampleFmp4({ contentKey, sample1Plain, sample2Plain, iv1, iv2 });
  const decMp4 = Buffer.from(__internal.decryptCencMp4(encMp4, contentKey, 210.5));

  // Verify encryption boxes are stripped and enca became mp4a
  assert.equal(decMp4.indexOf(Buffer.from('enca', 'ascii')), -1, 'enca must be replaced');
  assert.notEqual(decMp4.indexOf(Buffer.from('mp4a', 'ascii')), -1, 'mp4a must be present');
  assert.equal(decMp4.indexOf(Buffer.from('sinf', 'ascii')), -1, 'sinf must be stripped');
  assert.equal(decMp4.indexOf(Buffer.from('pssh', 'ascii')), -1, 'pssh must be stripped');
  assert.equal(decMp4.indexOf(Buffer.from('sidx', 'ascii')), -1, 'sidx must be stripped');
  assert.equal(decMp4.indexOf(Buffer.from('senc', 'ascii')), -1, 'senc must be stripped');
  assert.equal(decMp4.indexOf(Buffer.from('saiz', 'ascii')), -1, 'saiz must be stripped');
  assert.equal(decMp4.indexOf(Buffer.from('saio', 'ascii')), -1, 'saio must be stripped');

  // Verify mvhd duration patched to ~210500ms
  const mvhdPos = decMp4.indexOf(Buffer.from('mvhd', 'ascii')) - 4;
  assert.equal(decMp4.readUInt32BE(mvhdPos + 24), 210500);

  // Verify trun data_offset points right into mdat payload and sample bytes match original plaintext bit-for-bit!
  const moofPos = decMp4.indexOf(Buffer.from('moof', 'ascii')) - 4;
  const moofSize = decMp4.readUInt32BE(moofPos);
  const trunPos = decMp4.indexOf(Buffer.from('trun', 'ascii'), moofPos) - 4;
  const dataOffset = decMp4.readInt32BE(trunPos + 16);
  assert.equal(dataOffset, moofSize + 8, 'trun data_offset must point to mdat payload');

  const payloadStart = moofPos + dataOffset;
  assert.deepEqual(decMp4.subarray(payloadStart, payloadStart + sample1Plain.length), sample1Plain);
  assert.deepEqual(
    decMp4.subarray(payloadStart + sample1Plain.length, payloadStart + sample1Plain.length + sample2Plain.length),
    sample2Plain
  );
});

test('end-to-end signIn, TTML word-synced lyrics, and full 256k AAC Widevine stream + mediaCache hit', async () => {
  resetMocks();

  // Build valid unexpired WebPlayKid JWT
  const jwtHeader = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256', kid: 'WebPlayKid' })).toString('base64url');
  const jwtPayload = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 86400 })).toString('base64url');
  const mockDevJwt = `${jwtHeader}.${jwtPayload}.sig1234567890`;

  const kid = Buffer.from('a1b2c3d4e5f60718293a4b5c6d7e8f90', 'hex');
  const contentKey = Buffer.from('102030405060708090a0b0c0d0e0f001', 'hex');
  const plainSample1 = Buffer.from('DECRYPTED_AAC_FRAME_ONE_'.repeat(16));
  const plainSample2 = Buffer.from('DECRYPTED_AAC_FRAME_TWO_'.repeat(12));
  const encMp4 = buildEncryptedSampleFmp4({
    contentKey,
    sample1Plain: plainSample1,
    sample2Plain: plainSample2,
    iv1: Buffer.from('0102030405060708', 'hex'),
    iv2: Buffer.from('0807060504030201', 'hex')
  });

  // Extract device public key so mock license server can return a real Widevine LICENSE
  const tmpSess = __internal.createWidevineSession(kid);
  const privKeyObj = crypto.createPrivateKey({ key: Buffer.from(tmpSess.device.keyDer), format: 'der', type: 'pkcs1' });
  const pubKeyObj = crypto.createPublicKey(privKeyObj);

  let mediaDownloads = 0;
  let licenseCalls = 0;

  webSignInHandler = async () => ({ cookie: 'foo=bar; media-user-token=MOCK_MUT_TOKEN_1234567890; path=/' });
  fetchHandler = async (url, init) => {
    if (url.includes('music.apple.com/us/browse')) {
      return new Response('<script src="/assets/index~abc123.js"></script>', { status: 200 });
    }
    if (url.includes('/assets/index~abc123.js')) {
      return new Response(`const token="${mockDevJwt}";`, { status: 200 });
    }
    if (url.includes('/v1/me/storefront')) {
      return new Response(JSON.stringify({ data: [{ id: 'cn' }] }), { status: 200 });
    }
    if (url.includes('/v1/me/account')) {
      return new Response(JSON.stringify({ meta: { subscription: { active: true } } }), { status: 200 });
    }
    if (url.includes('/v1/me/social/profile')) {
      return new Response(JSON.stringify({ data: [{ id: 'u-1', attributes: { name: 'Ricky' } }] }), { status: 200 });
    }
    if (url.includes('/syllable-lyrics')) {
      const ttml = `<tt><head><metadata><iTunesMetadata><translations><translation><text for="L1">你好世界</text></translation></translations></iTunesMetadata></metadata></head><body><div><p begin="00:01.000" end="00:03.500" itunes:key="L1"><span begin="00:01.000" end="00:02.000">Hello</span> <span begin="00:02.100" end="00:03.500">World</span></p></div></body></tt>`;
      return new Response(JSON.stringify({ data: [{ attributes: { ttml } }] }), { status: 200 });
    }
    if (url.includes('wa/webPlayback')) {
      return new Response(JSON.stringify({
        songList: [{ 'hls-playlist-url': 'https://aod.itunes.apple.com/song/12345.m3u8' }]
      }), { status: 200 });
    }
    if (url.includes('12345.m3u8')) {
      const m3u8 = [
        '#EXTM3U',
        `#EXT-X-KEY:METHOD=SAMPLE-AES-CTR,URI="data:text/plain;base64,${kid.toString('base64')}",KEYFORMAT="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"`,
        '#EXT-X-MAP:URI="12345_aac256.m4a"',
        '#EXTINF:180.5,',
        '12345_aac256.m4a'
      ].join('\n');
      return new Response(m3u8, { status: 200 });
    }
    if (url.includes('acquireWebPlaybackLicense')) {
      licenseCalls++;
      const reqJson = JSON.parse(String(init.body));
      const chBytes = Buffer.from(reqJson.challenge, 'base64');
      const chMsg = __internal.decodeProto(chBytes);
      const reqBytes = chMsg.bytes(2);
      const sessionKey = crypto.randomBytes(16);
      const { encKey, authKey } = __internal.deriveWidevineKeys(sessionKey, reqBytes);
      const keyIv = crypto.randomBytes(16);
      const encC = crypto.createCipheriv('aes-128-cbc', encKey, keyIv);
      const encKeyBytes = Buffer.concat([encC.update(contentKey), encC.final()]);
      const kc = __internal.encodeProto([[1, kid], [2, keyIv], [3, encKeyBytes], [4, 2]]);
      const body = __internal.encodeProto([[3, kc]]);
      const mac = crypto.createHmac('sha256', authKey).update(body).digest();
      const skCipher = crypto.publicEncrypt(
        { key: pubKeyObj, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' },
        sessionKey
      );
      const lic = __internal.encodeProto([[1, 2], [2, body], [3, new Uint8Array(mac)], [4, new Uint8Array(skCipher)]]);
      return new Response(JSON.stringify({ status: 0, license: Buffer.from(lic).toString('base64') }), { status: 200 });
    }
    if (url.includes('12345_aac256.m4a')) {
      mediaDownloads++;
      return new Response(encMp4, { status: 200 });
    }
    return new Response('{}', { status: 200 });
  };

  // 1. Sign in via WebView cookie capture
  const acc = await plugin.signIn();
  assert.equal(acc.id, 'u-1');
  assert.equal(acc.name, 'Ricky');

  // 2. Word-synced TTML lyrics + translation
  const lyr = await plugin.lyrics({ id: '12345' });
  assert.ok(lyr && lyr.lines.length === 1);
  assert.equal(lyr.lines[0].text, 'Hello World');
  assert.equal(lyr.lines[0].translation, '你好世界');
  assert.equal(lyr.lines[0].words.length, 2);

  // 3. First stream() downloads, acquires Widevine key, decrypts fMP4, writes to host.mediaCache
  const s1 = await plugin.stream({ id: '12345' });
  assert.ok(s1.url.startsWith('file://'));
  assert.equal(s1.codec, 'aac');
  assert.equal(s1.bitRate, 256000);
  assert.equal(licenseCalls, 1);
  assert.equal(mediaDownloads, 1);
  const written = fs.readFileSync(s1.url.slice('file://'.length));
  assert.notEqual(written.indexOf(plainSample1), -1, 'decrypted AAC frame 1 must be written to local file');
  assert.notEqual(written.indexOf(plainSample2), -1, 'decrypted AAC frame 2 must be written to local file');

  // 4. Second stream() hits host.mediaCache immediately with zero extra network calls
  const s2 = await plugin.stream({ id: '12345' });
  assert.equal(s2.url, s1.url);
  assert.equal(licenseCalls, 1);
  assert.equal(mediaDownloads, 1);

  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('MyGo/Molly protocol contract shapes for search, browse, album, artist, liked, savedAlbums, and stationNext', async () => {
  resetMocks();
  const jwtHeader = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256', kid: 'WebPlayKid' })).toString('base64url');
  const jwtPayload = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 86400 })).toString('base64url');
  const mockDevJwt = `${jwtHeader}.${jwtPayload}.sig1234567890`;
  storage.set('am_dev_token_v1', { token: mockDevJwt, expiresAt: Date.now() + 86400_000 });
  storage.set('am_session_v1', { mediaUserToken: 'mut_test', storefront: 'cn', account: { id: 'u-1', name: 'Test' } });

  const sampleSong = {
    id: '535824738',
    type: 'songs',
    attributes: {
      name: '晴天',
      artistName: '周杰伦',
      albumName: '叶惠美',
      durationInMillis: 269000,
      artwork: { url: 'https://is1-ssl.mzstatic.com/image/thumb/{w}x{h}bb.jpg' }
    }
  };
  const sampleAlbum = {
    id: '535824700',
    type: 'albums',
    attributes: { name: '叶惠美', artistName: '周杰伦', releaseDate: '2003-07-31', trackCount: 11 },
    relationships: { tracks: { data: [sampleSong] } }
  };
  const sampleArtist = {
    id: '300117743',
    type: 'artists',
    attributes: { name: '周杰伦' },
    views: { 'top-songs': { data: [sampleSong] }, 'full-albums': { data: [sampleAlbum] } }
  };

  fetchHandler = async (url) => {
    if (url.includes('/search?')) {
      return new Response(JSON.stringify({ results: { songs: { data: [sampleSong], next: '/next' } } }), { status: 200 });
    }
    if (url.includes('/charts?')) {
      return new Response(JSON.stringify({ results: { songs: [{ data: [sampleSong] }] } }), { status: 200 });
    }
    if (url.includes('/catalog/cn/albums/535824700')) {
      return new Response(JSON.stringify({ data: [sampleAlbum] }), { status: 200 });
    }
    if (url.includes('/catalog/cn/artists/300117743')) {
      return new Response(JSON.stringify({ data: [sampleArtist] }), { status: 200 });
    }
    if (url.includes('/v1/me/library/albums')) {
      return new Response(JSON.stringify({ data: [sampleAlbum], next: '/next' }), { status: 200 });
    }
    if (url.includes('/v1/me/library/songs')) {
      return new Response(JSON.stringify({ data: [sampleSong] }), { status: 200 });
    }
    if (url.includes('/v1/me/stations/next-tracks/ra.1')) {
      return new Response(JSON.stringify({ data: [sampleSong] }), { status: 200 });
    }
    return new Response(JSON.stringify({ data: [] }), { status: 200 });
  };

  const sr = await plugin.search({ query: '晴天', kind: 'tracks', offset: 0 });
  assert.equal(sr.tracks.length, 1);
  assert.equal(sr.tracks[0].name, '晴天');
  assert.equal(sr.more, true);
  assert.ok(Array.isArray(sr.albums) && Array.isArray(sr.artists) && Array.isArray(sr.playlists) && Array.isArray(sr.shows));

  const br = await plugin.browse({ page: 'charts' });
  assert.equal(br.sections.length, 1);
  assert.equal(br.sections[0].tracks.length, 1);

  const al = await plugin.album({ id: '535824700' });
  assert.equal(al.album.id, '535824700');
  assert.equal(al.album.released, '2003-07-31');
  assert.equal(al.tracks.length, 1);

  const ar = await plugin.artist({ id: '300117743' });
  assert.equal(ar.artist.name, '周杰伦');
  assert.equal(ar.tracks.length, 1);
  assert.equal(ar.albums.length, 1);

  const sa = await plugin.savedAlbums({ offset: 0 });
  assert.equal(sa.albums.length, 1);
  assert.equal(sa.more, true);

  const lk = await plugin.liked({ offset: 0 });
  assert.equal(lk.tracks.length, 1);
  assert.equal(lk.more, false);

  const st = await plugin.stationNext({ id: 'ra.1' });
  assert.ok(Array.isArray(st) && st.length === 1 && st[0].id === '535824738');
});

test('Carbon P0/P1/P2 fixes: asset priority, tfhd.base_data_offset + mfra + native aesCtrBatch, 56B PSSH, multi-seg HLS, nested TTML x-bg & lang, library CRUD & favorites, long cookies, cbcs guard, pagination', async () => {
  resetMocks();

  // P0-1: selectCencPlaylistAsset must prefer song.assets 28:ctrp256 over hls-playlist-url (Master Playlist)
  const picked256 = __internal.selectCencPlaylistAsset({
    'hls-playlist-url': 'https://cdn.example/master.m3u8',
    assets: [
      { flavor: '32:ctrp64', URL: 'https://cdn.example/64.m3u8' },
      { flavor: '28:ctrp256', URL: 'https://cdn.example/256.m3u8' }
    ]
  });
  assert.equal(picked256.url, 'https://cdn.example/256.m3u8');
  assert.equal(picked256.bitRate, 256000);

  const picked64 = __internal.selectCencPlaylistAsset({
    'hls-playlist-url': 'https://cdn.example/master.m3u8',
    assets: [{ flavor: '32:ctrp64', URL: 'https://cdn.example/64.m3u8' }]
  });
  assert.equal(picked64.url, 'https://cdn.example/64.m3u8');
  assert.equal(picked64.bitRate, 64000);

  // P1-4: 56-byte Apple PSSH box with trailing protection_scheme='cenc' must yield exact 16-byte KID
  const realKid = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const wvPsshData = __internal.encodeProto([[1, 1], [2, realKid], [9, 0x63656e63]]);
  const psshHdr = Buffer.alloc(24);
  psshHdr.writeUInt32BE(0, 0); // v0
  Buffer.from('edef8ba979d64acea3c827dcd51d21ed', 'hex').copy(psshHdr, 4);
  psshHdr.writeUInt32BE(wvPsshData.length, 20);
  const fullPsshBox = makeBox('pssh', psshHdr, wvPsshData);
  assert.deepEqual(Buffer.from(__internal.extractWidevineKid16(new Uint8Array(fullPsshBox))), realKid);

  // Widevine session must include algorithm=1 in WidevinePsshData
  const wvSess = __internal.createWidevineSession(new Uint8Array(fullPsshBox));
  const reqProto = __internal.decodeProto(wvSess.request);
  const contentIdProto = __internal.decodeProto(reqProto.bytes(2));
  const wvPsshProto = __internal.decodeProto(contentIdProto.bytes(1));
  const innerPsshData = __internal.decodeProto(wvPsshProto.bytes(1));
  assert.equal(innerPsshData.num(1), 1, 'WidevinePsshData.algorithm must be 1 (AESCTR)');
  assert.deepEqual(Buffer.from(innerPsshData.bytes(2)), realKid);

  // P1-3: Multi-segment CMAF HLS playlist collection
  const multiPl = [
    '#EXTM3U',
    `#EXT-X-KEY:METHOD=SAMPLE-AES-CTR,URI="data:text/plain;base64,${Buffer.from(fullPsshBox).toString('base64')}",KEYFORMAT="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"`,
    '#EXT-X-MAP:URI="init.mp4"',
    '#EXTINF:6.0,',
    'seg_0.m4s',
    '#EXTINF:6.5,',
    'seg_1.m4s',
    '#EXT-X-ENDLIST'
  ].join('\n');
  const parsedPl = __internal.parseAacHlsPlaylist(multiPl, 'https://aod.cdn-apple.com/dir/index.m3u8');
  assert.equal(parsedPl.isMultiSegment, true);
  assert.equal(parsedPl.mediaUri, 'https://aod.cdn-apple.com/dir/init.mp4');
  assert.deepEqual(parsedPl.segments, [
    'https://aod.cdn-apple.com/dir/seg_0.m4s',
    'https://aod.cdn-apple.com/dir/seg_1.m4s'
  ]);
  assert.equal(parsedPl.duration, 12.5);

  // P0-2 + P1-7 + P2-2: fMP4 with tfhd.base_data_offset (0x000001) + trailing mfra + native host.crypto.aesCtrBatch
  const contentKey = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const s1Plain = crypto.randomBytes(400);
  const iv1 = Buffer.from('1122334455667788', 'hex');
  const c1 = crypto.createCipheriv('aes-128-ctr', contentKey, Buffer.concat([iv1, Buffer.alloc(8)]));
  const s1Enc = Buffer.concat([c1.update(s1Plain), c1.final()]);

  const ftyp = makeBox('ftyp', Buffer.from('isom\x00\x00\x02\x00isommp41', 'binary'));
  const mvhd = makeBox('mvhd', Buffer.alloc(100));
  const frma = makeBox('frma', Buffer.from('mp4a', 'ascii'));
  const schmPayload = Buffer.alloc(12);
  schmPayload.write('cenc', 4, 4, 'ascii');
  const schm = makeBox('schm', schmPayload);
  const tencPayload = Buffer.alloc(24);
  tencPayload[6] = 1;
  tencPayload[7] = 8;
  const tenc = makeBox('tenc', tencPayload);
  const sinf = makeBox('sinf', frma, schm, makeBox('schi', tenc));
  const enca = makeBox('enca', Buffer.alloc(28), makeBox('esds', Buffer.from([0, 0, 0, 0, 3, 1, 0])), sinf);
  const stsdHdr = Buffer.alloc(8);
  stsdHdr.writeUInt32BE(1, 4);
  const moov = makeBox('moov', mvhd, makeBox('trak', makeBox('mdia', makeBox('minf', makeBox('stbl', makeBox('stsd', stsdHdr, enca))))), makeBox('pssh', Buffer.alloc(24)));
  const sidx = makeBox('sidx', Buffer.alloc(40));

  // Build moof with tfhd base_data_offset (0x000001) + trun data_offset (0x000201)
  const tfhdPayload = Buffer.alloc(16);
  tfhdPayload.writeUInt32BE(0x000001, 0);
  tfhdPayload.writeUInt32BE(1, 4);
  tfhdPayload.writeBigUInt64BE(BigInt(ftyp.length + moov.length + sidx.length), 8); // original moof start!
  const tfhd = makeBox('tfhd', tfhdPayload);
  const sencHdr = Buffer.alloc(8);
  sencHdr.writeUInt32BE(0, 0); // no subsamples -> exercises native aesCtrBatch!
  sencHdr.writeUInt32BE(1, 4);
  const senc = makeBox('senc', sencHdr, iv1);
  const trunPayload = Buffer.alloc(16);
  trunPayload.writeUInt32BE(0x000201, 0);
  trunPayload.writeUInt32BE(1, 4);
  trunPayload.writeInt32BE(0, 8); // patched below
  trunPayload.writeUInt32BE(s1Enc.length, 12);
  const trun = makeBox('trun', trunPayload);
  const moof = makeBox('moof', makeBox('mfhd', Buffer.alloc(8)), makeBox('traf', tfhd, trun, senc));
  const trunPosInOrig = moof.indexOf(Buffer.from('trun', 'ascii'));
  moof.writeInt32BE(moof.length + 8, trunPosInOrig + 4 + 8);
  const mdat = makeBox('mdat', s1Enc);
  const mfra = makeBox('mfra', Buffer.alloc(32));
  const fullMp4 = new Uint8Array(Buffer.concat([ftyp, moov, sidx, moof, mdat, mfra]));

  let batchCalls = 0;
  globalThis.host.crypto = {
    aesCtrBatch(key, data, ivsConcat, offsets, lengths) {
      batchCalls++;
      for (let i = 0; i < offsets.length; i++) {
        const iv = Buffer.from(ivsConcat.subarray(i * 16, i * 16 + 16));
        const dec = crypto.createCipheriv('aes-128-ctr', Buffer.from(key), iv);
        const out = Buffer.concat([dec.update(data.subarray(offsets[i], offsets[i] + lengths[i])), dec.final()]);
        data.set(out, offsets[i]);
      }
    }
  };
  const decWithBase = Buffer.from(__internal.decryptCencMp4(fullMp4, contentKey, 180));
  delete globalThis.host.crypto;
  assert.equal(batchCalls, 1, 'native host.crypto.aesCtrBatch must be invoked once for full-sample moof');
  assert.equal(decWithBase.indexOf(Buffer.from('mfra', 'ascii')), -1, 'stale mfra must be stripped');
  const newMoofPos = decWithBase.indexOf(Buffer.from('moof', 'ascii')) - 4;
  const newTfhdPos = decWithBase.indexOf(Buffer.from('tfhd', 'ascii'), newMoofPos) - 4;
  const newTrunPos = decWithBase.indexOf(Buffer.from('trun', 'ascii'), newMoofPos) - 4;
  const updatedBase = Number(decWithBase.readBigUInt64BE(newTfhdPos + 16));
  const updatedDataOff = decWithBase.readInt32BE(newTrunPos + 16);
  assert.equal(updatedBase, newMoofPos, 'tfhd.base_data_offset must be rewritten to new moof byte offset');
  assert.deepEqual(
    decWithBase.subarray(updatedBase + updatedDataOff, updatedBase + updatedDataOff + s1Plain.length),
    s1Plain,
    'sample located via updated tfhd.base_data_offset + trun.data_offset must match plaintext bit-for-bit'
  );

  // P2-2: cbcs scheme must throw unsupported
  const cbcsSchm = Buffer.alloc(12);
  cbcsSchm.write('cbcs', 4, 4, 'ascii');
  const cbcsMp4 = new Uint8Array(Buffer.concat([
    ftyp,
    makeBox('moov', mvhd, makeBox('trak', makeBox('mdia', makeBox('minf', makeBox('stbl', makeBox('stsd', stsdHdr,
      makeBox('enca', Buffer.alloc(28), makeBox('sinf', frma, makeBox('schm', cbcsSchm), makeBox('schi', tenc)))
    ))))))
  ]));
  assert.throws(() => __internal.decryptCencMp4(cbcsMp4, contentKey, 10), /Unsupported MP4 encryption scheme: cbcs/);

  // P1-6: Nested x-bg background vocals & multi-language translation priority
  const complexTtml = `
    <tt><head><metadata>
      <translations>
        <translation type="subtitle" xml:lang="zh-Hans"><text itunes:for="L1">中文翻译</text></translation>
        <translation type="pronunciation" xml:lang="en-Latn"><text itunes:for="L1">ni hao</text></translation>
      </translations>
    </metadata></head>
    <body><div>
      <p begin="00:01.000" end="00:04.000" itunes:key="L1">
        <span begin="00:01.000" end="00:01.500">Lead</span>
        <span ttm:role="x-bg"><span begin="00:02.000" end="00:02.500">(Back</span> <span begin="00:02.500" end="00:03.200">ground)</span></span>
      </p>
    </div></body></tt>`;
  const parsedTtml = __internal.parseAppleTTML(complexTtml);
  assert.equal(parsedTtml.lines.length, 1);
  assert.equal(parsedTtml.lines[0].translation, '中文翻译');
  assert.equal(parsedTtml.lines[0].words.length, 3, 'First nested x-bg word must NOT be swallowed');
  assert.equal(parsedTtml.lines[0].text, 'Lead (Back ground)');

  // P2-1: Long >10 KB Cookie + quoted media-user-token
  const longCookie = `pad=${'a'.repeat(10000)}; media-user-token="Atza_LONG_TOKEN_12345=="; other=1`;
  assert.equal(__internal.extractMediaUserToken(longCookie), 'Atza_LONG_TOKEN_12345==');

  // P0-3 + P1-5 + P2-3: Library playlist mine/fixed, removeFromPlaylist catalog->i.* + mode=all, saveAlbum catalog->l.*, favorites, pagination
  const jwtHeader = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256', kid: 'WebPlayKid' })).toString('base64url');
  const jwtPayload = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 86400 })).toString('base64url');
  storage.set('am_dev_token_v1', { token: `${jwtHeader}.${jwtPayload}.sig`, expiresAt: Date.now() + 86400_000 });
  storage.set('am_session_v1', { mediaUserToken: 'mut_ok', storefront: 'cn', account: { id: 'u-1', name: 'Test' } });

  const calls = [];
  fetchHandler = async (url, init) => {
    calls.push({ method: init.method || 'GET', url });
    if (url.includes('/v1/me/library/playlists?')) {
      return new Response(JSON.stringify({
        data: [
          { id: 'p.fav', type: 'library-playlists', attributes: { name: 'Favorite Songs', canEdit: false, tags: ['favorited'] } },
          { id: 'p.mine', type: 'library-playlists', attributes: { name: 'My Mix', canEdit: true } }
        ]
      }), { status: 200 });
    }
    if (url.includes('/v1/me/library/playlists/p.mine/tracks') && (init.method || 'GET') === 'GET') {
      return new Response(JSON.stringify({
        data: [{ id: 'i.libSong99', type: 'library-songs', attributes: { name: 'S', artistName: 'A', playParams: { catalogId: '535824738' } } }]
      }), { status: 200 });
    }
    if (url.includes('/v1/me/library/playlists/p.fav/tracks')) {
      return new Response(JSON.stringify({
        data: [{ id: 'i.fav1', type: 'library-songs', attributes: { name: 'FavSong', artistName: 'A', playParams: { catalogId: '777' } } }]
      }), { status: 200 });
    }
    if (url.includes('/v1/catalog/cn/albums/535824700/library')) {
      return new Response(JSON.stringify({ data: [{ id: 'l.libAlb1', type: 'library-albums' }] }), { status: 200 });
    }
    if (url.includes('/v1/catalog/cn/playlists/pl.big')) {
      return new Response(JSON.stringify({
        data: [{
          id: 'pl.big',
          type: 'playlists',
          attributes: { name: 'Big' },
          relationships: {
            tracks: {
              data: [{ id: '1', type: 'songs', attributes: { name: 'T1', artistName: 'A' } }],
              next: '/v1/catalog/cn/playlists/pl.big/tracks?offset=1'
            }
          }
        }]
      }), { status: 200 });
    }
    if (url.includes('/v1/catalog/cn/playlists/pl.big/tracks?offset=1')) {
      return new Response(JSON.stringify({
        data: [{ id: '2', type: 'songs', attributes: { name: 'T2', artistName: 'A' } }]
      }), { status: 200 });
    }
    return new Response(JSON.stringify({ data: [] }), { status: 200 });
  };

  const pls = await plugin.playlists();
  assert.equal(pls[0].fixed, true);
  assert.equal(pls[0].mine, false);
  assert.equal(pls[1].mine, true);

  await plugin.removeFromPlaylist({ id: 'p.mine', trackIds: ['535824738'] });
  const delPlCall = calls.find((c) => c.method === 'DELETE' && c.url.includes('/p.mine/tracks'));
  assert.ok(delPlCall && delPlCall.url.includes('i.libSong99') && delPlCall.url.includes('mode=all'));

  await plugin.saveAlbum({ id: '535824700', on: false });
  const delAlbCall = calls.find((c) => c.method === 'DELETE' && c.url.includes('/v1/me/library/albums/l.libAlb1'));
  assert.ok(delAlbCall, 'saveAlbum(on:false) must resolve catalog ID to l.* library album ID');

  await plugin.like({ id: '535824738', on: true });
  assert.ok(calls.some((c) => c.method === 'POST' && c.url.includes('/v1/me/favorites')));

  const favTracks = await plugin.liked({ offset: 0 });
  assert.equal(favTracks.tracks.length, 1);
  assert.equal(favTracks.tracks[0].id, '777');

  const bigPl = await plugin.playlist({ id: 'pl.big' });
  assert.equal(bigPl.tracks.length, 2, 'playlist() must follow relationships.tracks.next pagination');
});
