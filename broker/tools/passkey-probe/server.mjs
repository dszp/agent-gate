// Passkey probe: does the passkey sheet work on iOS/macOS for an HTTPS origin,
// does a signature bound to an exact set of requests verify server-side, and
// does the passkey provider support the WebAuthn PRF extension (and return the
// same bytes for the same salt)? Throwaway test for the opgate broker design.
// Zero dependencies: the browser hands over the SPKI public key
// (getPublicKey) and authenticator data, so no CBOR parsing is needed.
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const RP_ID = process.env.RP_ID;
const ORIGIN = process.env.ORIGIN;
if (!RP_ID || !ORIGIN) {
  console.error('usage: RP_ID=host.example.net ORIGIN=https://host.example.net:8792 [PORT=8791] [DATA=creds.json] node server.mjs');
  process.exit(1);
}
const PORT = Number(process.env.PORT || 8791);
const DATA = process.env.DATA || path.join(path.dirname(new URL(import.meta.url).pathname), 'creds.json');
const PAGE = fs.readFileSync(new URL('./index.html', import.meta.url), 'utf8')
  .replaceAll('__RP_ID__', RP_ID).replaceAll('__ORIGIN__', ORIGIN);

// Known authenticator AAGUIDs, for labelling only; the raw value is always shown.
const AAGUIDS = {
  'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'iCloud Keychain',
  '00000000-0000-0000-0000-000000000000': 'zeroed (no attestation / platform hides it)',
};

// Fake pending agent requests, standing in for what the broker would queue.
const PENDING = [
  { id: 'r1', project: 'example-app', ref: 'op://Example-Vault/Example API/token', reason: 'deploy the worker' },
  { id: 'r2', project: 'example-cli', ref: 'op://Example-Vault/Example Service/key', reason: 'run the test suite' },
  { id: 'r3', project: 'example-portal', ref: 'op://Example-Vault-2/example-api-token', reason: 'refresh portal config' },
];

let creds = fs.existsSync(DATA) ? JSON.parse(fs.readFileSync(DATA, 'utf8')) : [];
const saveCreds = () => fs.writeFileSync(DATA, JSON.stringify(creds, null, 2), { mode: 0o600 });
// PRF: one fixed salt per server run, in memory only. We keep only a SHA-256 of
// the last PRF output per credential+platform, never the output itself.
const PRF_SALT = crypto.randomBytes(32);
const prfLast = new Map(); // `${credentialId}|${platform}` -> sha256 hex of last PRF output
const platformOf = (ua = '') => (/iPhone|iPad|iPod/.test(ua) ? 'iOS' : /Macintosh|Mac OS X/.test(ua) ? 'macOS' : 'other');
const challenges = new Map(); // b64url challenge -> { kind, exp, payload? }

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');
const sha256 = (...parts) => { const h = crypto.createHash('sha256'); parts.forEach((p) => h.update(p)); return h.digest(); };
const log = (event, detail) => console.log(JSON.stringify({ t: new Date().toISOString(), ...detail, event }));

function issueChallenge(kind, extra = {}) {
  const nonce = crypto.randomBytes(32);
  const entry = { kind, exp: Date.now() + 120_000, ...extra };
  // For approvals the challenge is the hash of the exact request set plus a
  // nonce, so the signature covers those requests and nothing else.
  const challenge = extra.payload ? sha256(Buffer.from(extra.payload), nonce) : nonce;
  challenges.set(b64u(challenge), entry);
  return b64u(challenge);
}

function takeChallenge(clientData, kind) {
  const entry = challenges.get(clientData.challenge);
  challenges.delete(clientData.challenge);
  if (!entry) throw new Error('unknown or reused challenge');
  if (entry.kind !== kind) throw new Error(`challenge was issued for ${entry.kind}`);
  if (Date.now() > entry.exp) throw new Error('challenge expired');
  return entry;
}

function parseAuthData(buf) {
  const flags = buf[32];
  const out = {
    rpIdHashOk: buf.subarray(0, 32).equals(sha256(RP_ID)),
    UP: !!(flags & 0x01), UV: !!(flags & 0x04), BE: !!(flags & 0x08), BS: !!(flags & 0x10), AT: !!(flags & 0x40),
    signCount: buf.readUInt32BE(33),
  };
  if (out.AT && buf.length >= 53) {
    const h = buf.subarray(37, 53).toString('hex');
    out.aaguid = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    out.authenticator = AAGUIDS[out.aaguid] || 'unknown';
  }
  return out;
}

function checkClientData(b64, type) {
  const raw = unb64u(b64);
  const cd = JSON.parse(raw.toString('utf8'));
  if (cd.type !== type) throw new Error(`clientData.type ${cd.type}, expected ${type}`);
  if (cd.origin !== ORIGIN) throw new Error(`origin ${cd.origin}, expected ${ORIGIN}`);
  return { raw, cd };
}

const routes = {
  'GET /api/pending': () => ({ pending: PENDING, credentials: creds.map((c) => ({ id: c.id, authenticator: c.authenticator, created: c.created })) }),

  'POST /api/register/begin': () => ({ challenge: issueChallenge('register'), userId: b64u(crypto.randomBytes(16)) }),

  'POST /api/register/finish': (body, req) => {
    const { raw, cd } = checkClientData(body.clientDataJSON, 'webauthn.create');
    takeChallenge(cd, 'register');
    if (!body.publicKey) throw new Error('browser did not return getPublicKey(); cannot store key without CBOR parsing');
    const ad = parseAuthData(unb64u(body.authenticatorData));
    if (!ad.rpIdHashOk) throw new Error('rpIdHash mismatch');
    if (!ad.UP || !ad.UV) throw new Error(`user presence/verification missing (UP=${ad.UP} UV=${ad.UV})`);
    crypto.createPublicKey({ key: unb64u(body.publicKey), format: 'der', type: 'spki' }); // parses or throws
    const rec = { id: body.id, publicKey: body.publicKey, alg: body.alg, aaguid: ad.aaguid, authenticator: ad.authenticator,
      BE: ad.BE, BS: ad.BS, transports: body.transports, created: new Date().toISOString(), ua: req.headers['user-agent'] };
    creds = creds.filter((c) => c.id !== rec.id).concat(rec);
    saveCreds();
    const prfEnabled = typeof body.prfEnabled === 'boolean' ? body.prfEnabled : null;
    log('register', { prf_enabled: prfEnabled, id: rec.id, alg: rec.alg, aaguid: rec.aaguid, authenticator: rec.authenticator, flags: ad, ua: rec.ua, clientDataBytes: raw.length });
    return { ok: true, registered: rec, prfEnabled };
  },

  'POST /api/approve/begin': (body) => {
    const selected = PENDING.filter((p) => (body.ids || []).includes(p.id));
    if (!selected.length) throw new Error('select at least one request');
    if (!creds.length) throw new Error('register a passkey first');
    const payload = JSON.stringify({ approve: selected, exp: Date.now() + 120_000 });
    return { challenge: issueChallenge('approve', { payload }), payload, allow: creds.map((c) => c.id), prfSalt: b64u(PRF_SALT) };
  },

  'POST /api/approve/finish': (body, req) => {
    const { raw, cd } = checkClientData(body.clientDataJSON, 'webauthn.get');
    const entry = takeChallenge(cd, 'approve');
    const cred = creds.find((c) => c.id === body.id);
    if (!cred) throw new Error('unknown credential id');
    const authData = unb64u(body.authenticatorData);
    const ad = parseAuthData(authData);
    if (!ad.rpIdHashOk) throw new Error('rpIdHash mismatch');
    if (!ad.UP || !ad.UV) throw new Error(`user presence/verification missing (UP=${ad.UP} UV=${ad.UV})`);
    const key = crypto.createPublicKey({ key: unb64u(cred.publicKey), format: 'der', type: 'spki' });
    const signed = Buffer.concat([authData, sha256(raw)]);
    const hash = cred.alg === -8 ? null : 'sha256'; // Ed25519 takes no digest; ES256/RS256 use SHA-256
    const ok = crypto.verify(hash, signed, key, unb64u(body.signature));
    if (!ok) throw new Error('signature did not verify');
    const approved = JSON.parse(entry.payload).approve;
    // PRF: compare a hash of this output with the previous one for the same
    // credential on the same platform. The value itself is never logged or returned.
    const platform = platformOf(req.headers['user-agent']);
    let prf = 'absent', prfStable = null, prfCross = 'n/a';
    if (typeof body.prf === 'string' && body.prf.length > 0 && body.prf.length < 256) {
      prf = 'present';
      const digest = sha256(unb64u(body.prf)).toString('hex');
      const prfKey = `${cred.id}|${platform}`;
      const prev = prfLast.get(prfKey);
      prfStable = prev === undefined ? 'first' : prev === digest;
      // Same credential, other platforms: do they derive the same secret?
      const others = [...prfLast].filter(([k]) => k.startsWith(`${cred.id}|`) && k !== prfKey).map(([, v]) => v);
      if (others.length) prfCross = others.every((v) => v === digest) ? 'match' : 'differ';
      prfLast.set(prfKey, digest);
    }
    log('approve', { credential: cred.id, authenticator: cred.authenticator, platform, prf, prf_stable: prfStable, prf_cross_platform: prfCross, approved: approved.map((a) => a.id), flags: ad, ua: req.headers['user-agent'] });
    return { ok: true, approved, flags: ad, platform, prf, prfStable, prfCross };
  },

  'POST /api/env': (body, req) => { log('env', { ...body, ua: req.headers['user-agent'], via: req.headers['x-forwarded-for'] || req.socket.remoteAddress }); return { ok: true }; },
};

http.createServer(async (req, res) => {
  const send = (code, obj, type = 'application/json') => {
    res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
    res.end(type === 'application/json' ? JSON.stringify(obj) : obj);
  };
  try {
    if (req.method === 'GET' && (req.url === '/' || req.url.startsWith('/?'))) return send(200, PAGE, 'text/html; charset=utf-8');
    const handler = routes[`${req.method} ${req.url}`];
    if (!handler) return send(404, { error: 'not found' });
    let body = '';
    for await (const chunk of req) { body += chunk; if (body.length > 64_000) throw new Error('body too large'); }
    send(200, await handler(body ? JSON.parse(body) : {}, req));
  } catch (err) {
    log('error', { url: req.url, error: err.message });
    send(400, { error: err.message });
  }
}).listen(PORT, '127.0.0.1', () => log('listening', { port: PORT, rpId: RP_ID, origin: ORIGIN }));
