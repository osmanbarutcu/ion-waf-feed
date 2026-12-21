#!/usr/bin/env node
// ION WAF CVE feed doğrulayıcı. Bağımlılık yok (yalnız Node 18+).
//
//   node scripts/validate.js [feed.json]
//
// Ortam değişkenleri:
//   ION_CVE_FEED_PUBKEY  Ed25519 genel anahtar (base64, 32 bayt). Verilirse imza doğrulanır.
//                        Verilmezse imza yalnız biçim olarak denetlenir (uyarı basılır).
//
// Çıkış kodu: 0 = geçerli, 1 = hata var. Hatalar tek tek yazılır.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const feedPath = path.resolve(process.argv[2] || path.join(ROOT, 'cve-feed.json'));
const sigPath = `${feedPath}.sig`;
const BENIGN = path.join(ROOT, 'testdata', 'benign.txt');

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const TARGET_RE = /^(path|query|body|cookie|header)(:[a-z0-9-]+)?$/;
const KEY_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,9}$/;
const MAX_PATTERN_LEN = 2000;
// Go (RE2) desteklemez. Motor Go ise bu yapılar çalışma anında derlenmez.
const NON_RE2 = [
  [/\(\?<?[=!]/, 'lookahead/lookbehind (RE2 desteklemez)'],
  [/\\[1-9]/, 'geri başvuru (RE2 desteklemez)'],
  [/\(\?<[A-Za-z]/, 'JS adlı grup sözdizimi (RE2: (?P<ad>...))'],
];

const errors = [];
const notes = [];
const fail = (m) => errors.push(m);

function readJson(p) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (e) { fail(`${path.basename(p)} okunamadı: ${e.message}`); return null; }
}

// Önceki commit'teki feed. İçerik değişmediyse (ör. yalnız README commit'i) sürüm denetimi atlanır.
function previousFeed() {
  try {
    const rel = path.relative(ROOT, feedPath);
    const old = execFileSync('git', ['show', `HEAD~1:${rel}`], { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString();
    return { text: old, version: Number(JSON.parse(old).version) || 0 };
  } catch { return { text: '', version: 0 }; }
}

function checkSignature() {
  if (!fs.existsSync(sigPath)) { fail('cve-feed.json.sig yok.'); return; }
  const sig = Buffer.from(fs.readFileSync(sigPath, 'utf8').trim(), 'base64');
  if (sig.length !== 64) { fail(`İmza 64 bayt olmalı, ${sig.length} bayt.`); return; }
  const pub = (process.env.ION_CVE_FEED_PUBKEY || '').trim();
  if (!pub) { notes.push('UYARI: ION_CVE_FEED_PUBKEY yok; imza yalnız biçim olarak denetlendi, DOĞRULANMADI.'); return; }
  const raw = Buffer.from(pub.split(',')[0], 'base64');
  if (raw.length !== 32) { fail('ION_CVE_FEED_PUBKEY 32 bayt Ed25519 anahtarı olmalı.'); return; }
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]);
  const key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (!crypto.verify(null, fs.readFileSync(feedPath), key, sig)) fail('İmza geçersiz: cve-feed.json ile cve-feed.json.sig uyuşmuyor.');
  else notes.push('İmza doğrulandı.');
}

// Go (RE2) başa yazılan "(?i)" gibi satır içi bayrakları destekler; JavaScript desteklemez.
// Bayrakları ayıklayıp RegExp bayrağına çevirir. "U" (açgözlü olmayan) JS'te yoktur: yok sayılır.
function compileRe2Like(pattern) {
  const m = /^\(\?([imsU]+)\)/.exec(pattern);
  if (!m) return new RegExp(pattern);
  const flags = [...new Set(m[1].replace('U', ''))].join('');
  return new RegExp(pattern.slice(m[0].length), flags);
}

function checkEntry(e, i, seen, benign) {
  const id = `girdi[${i}] ${e && e.key ? e.key : '?'}`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) { fail(`${id}: nesne olmalı.`); return; }
  if (typeof e.key !== 'string' || !KEY_RE.test(e.key)) fail(`${id}: key ${KEY_RE} desenine uymalı.`);
  else if (seen.has(e.key)) fail(`${id}: key tekrar ediyor.`);
  else seen.add(e.key);
  if (typeof e.name !== 'string' || !e.name.trim()) fail(`${id}: name boş.`);
  if (typeof e.description !== 'string') fail(`${id}: description metin olmalı.`);
  if (!SEVERITIES.has(e.severity)) fail(`${id}: severity ${[...SEVERITIES].join('|')} olmalı.`);
  if (typeof e.target !== 'string' || !TARGET_RE.test(e.target)) fail(`${id}: target ${TARGET_RE} desenine uymalı.`);
  if (typeof e.enabled !== 'boolean') fail(`${id}: enabled true/false olmalı.`);
  if (!Array.isArray(e.cve_ids) || e.cve_ids.length === 0) fail(`${id}: cve_ids dolu dizi olmalı.`);
  else for (const c of e.cve_ids) if (!CVE_RE.test(c)) fail(`${id}: geçersiz CVE kimliği "${c}".`);

  if (typeof e.pattern !== 'string' || !e.pattern) { fail(`${id}: pattern boş.`); return; }
  if (e.pattern.length > MAX_PATTERN_LEN) fail(`${id}: pattern ${MAX_PATTERN_LEN} karakterden uzun.`);
  for (const [re, why] of NON_RE2) if (re.test(e.pattern)) fail(`${id}: pattern ${why}.`);
  let compiled;
  try { compiled = compileRe2Like(e.pattern); } catch (err) { fail(`${id}: pattern derlenmiyor: ${err.message}`); return; }
  if (compiled.test('')) fail(`${id}: pattern boş metinle eşleşiyor (her isteği engeller).`);
  if (e.enabled === true) {
    const hit = benign.find((line) => compiled.test(line));
    if (hit !== undefined) fail(`${id}: temiz örnekle eşleşti (yanlış pozitif): ${hit.slice(0, 80)}`);
  }
}

const feed = readJson(feedPath);
if (feed) {
  if (!Number.isInteger(feed.version) || feed.version < 1) fail('version pozitif tam sayı olmalı.');
  else {
    const prev = previousFeed();
    const changed = prev.text !== '' && prev.text !== fs.readFileSync(feedPath, 'utf8');
    if (changed && feed.version <= prev.version) fail(`İçerik değişti ama version ${feed.version}, önceki sürüm ${prev.version} değerinden büyük değil (geri alma koruması).`);
  }
  if (!Array.isArray(feed.entries) || feed.entries.length === 0) fail('entries dolu dizi olmalı.');
  else {
    let benign = [];
    if (fs.existsSync(BENIGN)) benign = fs.readFileSync(BENIGN, 'utf8').split('\n').filter((l) => l.trim() && !l.startsWith('#'));
    else notes.push('UYARI: testdata/benign.txt yok; yanlış pozitif sınaması atlandı.');
    const seen = new Set();
    feed.entries.forEach((e, i) => checkEntry(e, i, seen, benign));
    notes.push(`${feed.entries.length} girdi, ${benign.length} temiz örnek, sürüm ${feed.version}.`);
  }
  checkSignature();
}

for (const n of notes) console.log(n);
if (errors.length) {
  console.error(`\n${errors.length} hata:`);
  for (const e of errors) console.error(` - ${e}`);
  process.exit(1);
}
console.log('Feed geçerli.');
