'use strict';
// Lets the owner's Business Hub read a short status summary and sign the owner in with one tap.
// Requests are signed by the hub; this app only needs the hub's public key, which it reads from HUB_URL.
// With HUB_URL not set, both routes answer 404 and nothing here is reachable.
const crypto = require('crypto');
const HUB = String(process.env.HUB_URL || '').trim().replace(/\/$/, '');
let key = null, keyAt = 0;

async function loadKey() {
  if (Date.now() - keyAt < 60e3) return;        // at most once a minute, even for bad signatures
  keyAt = Date.now();
  try {
    const r = await fetch(HUB + '/.well-known/hub-key', { redirect: 'error', signal: AbortSignal.timeout(20000) });
    if (r.ok) key = crypto.createPublicKey({ key: Buffer.from((await r.json()).key, 'base64'), format: 'der', type: 'spki' });
  } catch (e) { console.error('[hub] could not read the hub key:', e.message); }
}
const check = (text, sig) => { try { return !!key && crypto.verify(null, Buffer.from(text), key, Buffer.from(String(sig || ''), 'base64url')); } catch { return false; } };
async function signed(text, sig) {
  if (!/^https:\/\//.test(HUB) && !/^http:\/\/(127\.0\.0\.1|localhost)(:|$)/.test(HUB)) return false;
  if (!key) await loadKey();
  if (check(text, sig)) return true;
  await loadKey();                               // the hub may have a new key
  return check(text, sig);
}
const fresh = (ts, ms) => /^\d{13}$/.test(String(ts)) && Math.abs(Date.now() - Number(ts)) < ms;

/** Is this a status request from the hub? */
const feedOk = async (app, req) => !!HUB && fresh(req.headers['x-hub-ts'], 120e3) && signed(`feed\n${app}\n${req.headers['x-hub-ts']}`, req.headers['x-hub-sig']);

const used = new Map();
/** A sign-in link from the hub: good once, for 60 seconds. Returns the page to open, or null. */
async function loginOk(app, q) {
  const { ts, n, to, sig } = q || {};
  if (!HUB || ![ts, n, to, sig].every(v => typeof v === 'string') || !fresh(ts, 60e3) || n.length > 64 || to.length > 600 || !/^\/(?![\/\\])/.test(to) || to.includes('\\')) return null;
  if (!(await signed(`login\n${app}\n${ts}\n${n}\n${to}`, sig))) return null;
  for (const [k, t] of used) if (t < Date.now()) used.delete(k);
  if (used.has(n)) return null;
  used.set(n, Date.now() + 180e3);
  return to;
}
/** A tiny page that moves on by itself, so the new sign-in cookie is sent with the next page. */
const onward = to => { const t = to.replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';'); return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><meta http-equiv="refresh" content="0;url=${t}"><title>Signing in</title><p style="font-family:sans-serif;padding:24px"><a href="${t}">Continue</a></p>`; };
module.exports = { feedOk, loginOk, onward, on: () => !!HUB };
