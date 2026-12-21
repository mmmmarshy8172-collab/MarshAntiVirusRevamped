'use strict';
// Password vault: scrypt-derived key, AES-256-GCM file, auto-locks after 5 minutes.
const crypto = require('crypto'), fs = require('fs');
let file, key = null, salt = null, entries = [], timer = null;
const derive = (pw, s) => crypto.scryptSync(pw, s, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
function init(f) { file = f; }
const exists = () => fs.existsSync(file);
function need() { if (!key) throw new Error('Vault is locked'); }
function touch() { clearTimeout(timer); timer = setTimeout(lock, 5 * 60 * 1000); timer.unref && timer.unref(); }
function lock() { key = null; entries = []; clearTimeout(timer); }
function persist() {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(entries), 'utf8'), c.final()]);
  const payload = JSON.stringify({ v: 1, salt: salt.toString('hex'), iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), data: ct.toString('hex') });
  const temp = file + '.tmp-' + process.pid + '-' + crypto.randomBytes(6).toString('hex');
  try { fs.writeFileSync(temp, payload, { flag: 'wx', mode: 0o600 }); fs.renameSync(temp, file); }
  catch (error) { try { fs.unlinkSync(temp); } catch {} throw error; }
}
function unlock(pw) {
  if (typeof pw !== 'string' || pw.length > 1024) throw new Error('Master password is invalid or too long.');
  if (!exists()) {
    if (pw.length < 12) throw new Error('Choose a master password of at least 12 characters.');
    salt = crypto.randomBytes(16); key = derive(pw, salt); entries = []; persist(); touch(); return true; }
  if (pw.length < 8) throw new Error('Master password is too short.');
  const st = fs.statSync(file);
  if (!st.isFile() || st.size > 10 * 1024 * 1024) throw new Error('Vault file is invalid or too large.');
  const j = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!j || j.v !== 1 || !/^[a-f0-9]{32}$/i.test(j.salt || '') || !/^[a-f0-9]{24}$/i.test(j.iv || '') || !/^[a-f0-9]{32}$/i.test(j.tag || '') || !/^(?:[a-f0-9]{2})*$/i.test(j.data || '')) throw new Error('Vault file is malformed.');
  salt = Buffer.from(j.salt, 'hex');
  const k = derive(pw, salt);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', k, Buffer.from(j.iv, 'hex'));
    d.setAuthTag(Buffer.from(j.tag, 'hex'));
    entries = JSON.parse(Buffer.concat([d.update(Buffer.from(j.data, 'hex')), d.final()]).toString('utf8'));
    key = k; touch(); return true;
  } catch { throw new Error('Wrong master password'); }
}
function list() { need(); touch(); return entries; }
function save(l) {
  need();
  if (!Array.isArray(l) || l.length > 500) throw new Error('Vault supports up to 500 entries.');
  const s = (v, n) => String(v || '').slice(0, n);
  entries = l.map(e => ({ id: e.id || crypto.randomUUID(), site: s(e.site, 200), user: s(e.user, 200), pass: s(e.pass, 500), note: s(e.note, 500) }));
  persist(); touch(); return entries;
}
module.exports = { init, unlock, lock, list, save, status: () => ({ exists: exists(), unlocked: !!key }) };
