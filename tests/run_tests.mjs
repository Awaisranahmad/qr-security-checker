import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const A = require(path.join(rootDir, 'src', 'analyzer.js'));

let passed = 0;
let failed = 0;

function check(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    failed++;
    console.error(`  [FAIL] ${name}: ${err.message}`);
  }
}

console.log('\n=== 1. Analysis Engine Specification & Bonus Tests ===');
for (const r of A.runSelfTests()) {
  check(`(${r.group}) ${r.label} => ${r.expectedScore} (${r.expectedLevel})`, () => {
    assert.equal(r.passed, true, `Expected ${r.expectedScore}/${r.expectedLevel}, got ${r.actualScore}/${r.actualLevel} | ${r.rulesTriggered}`);
  });
}

console.log('\n=== 2. Security Hardening & Edge-Case Tests ===');
check('Masks Wi-Fi password before display/export', () => {
  const res = A.analyze('WIFI:T:WPA2;S:CampusNet;P:MySecretPass99;;');
  assert.equal(res.secretsMasked, 1);
  assert.equal(res.maskedContent.includes('MySecretPass99'), false);
  assert.equal(res.score, 10);
});

check('Masks URL userinfo & sensitive query parameters', () => {
  const res = A.analyze('https://admin:TopSecret123@example.com/reset?token=abc123xyz&otp=998877&page=1');
  assert.equal(res.maskedContent.includes('TopSecret123'), false);
  assert.equal(res.maskedContent.includes('abc123xyz'), false);
  assert.equal(res.maskedContent.includes('998877'), false);
  assert.equal(res.maskedContent.includes('page=1'), true);
});

check('Defangs dangerous URLs for safe sharing', () => {
  const out = A.defangUrl('https://paypa1-secure.xyz/verify');
  assert.equal(out.includes('hxxps://'), true);
  assert.equal(out.includes('[.]xyz'), true);
});

check('CSV export neutralizes formula injection (CWE-1236)', () => {
  for (const payload of ['=SUM(A1:A2)', '+cmd|calc', '-1+1', '@SUM(1+1)', '\t=1', '\r=1']) {
    const cell = A.sanitizeCsvCell(payload);
    assert.equal(cell.startsWith(`"'`), true, `Expected leading single-quote neutralization for ${JSON.stringify(payload)}, got ${cell}`);
  }
});

check('Valid EMVCo Pakistan Raast-style QR passes CRC-16 check', () => {
  const body = '0002010102115204000053035865405100.05802PK5911Coffee Shop6006Lahore6304';
  const crc = A.computeCrc16Ccitt(body);
  const res = A.analyze(body + crc);
  assert.equal(res.contentType, 'EMV Payment QR');
  assert.equal(res.score, 30);
  assert.equal(res.breakdown['CRC-16 Checksum'], `Valid (${crc})`);
});

check('Unicode homograph (Cyrillic а) triggers look-alike warning', () => {
  const res = A.analyze('https://p\u0430ypal.com/login');
  assert.equal(res.rules.some(r => r.id === 'lookalike_chars' || r.id === 'punycode'), true);
  assert.equal(res.score >= 25, true);
});

check('Long URL (>100 chars) adds +10', () => {
  const longUrl = 'https://example.org/docs/' + 'a'.repeat(95);
  const res = A.analyze(longUrl);
  assert.equal(res.rules.some(r => r.id === 'long_url'), true);
  assert.equal(res.score, 10);
});

check('Malformed URL triggers +40 warning', () => {
  const res = A.analyze('htttp://broken\\url');
  assert.equal(res.rules.some(r => r.id === 'malformed_url'), true);
  assert.equal(res.score, 40);
});

check('Masks secrets in the URL fragment (OAuth access_token) everywhere', () => {
  const res = A.analyze('https://example.com/callback#access_token=SECRET123&page=1');
  assert.equal(res.maskedContent.includes('SECRET123'), false);
  assert.equal(res.breakdown.Fragment.includes('SECRET123'), false);
  assert.equal(res.breakdown.Fragment.includes('page=1'), true);
  assert.equal(res.secretsMasked >= 1, true);
});

check('Masks tokens inside SMS and mailto bodies before history/export', () => {
  const sms = A.analyze('SMSTO:+923001234567:open https://example.com/x?token=SECRET123');
  assert.equal(sms.maskedContent.includes('SECRET123'), false);
  assert.equal(sms.defangedContent.includes('SECRET123'), false);
  assert.equal(sms.breakdown['Message Preview'].includes('SECRET123'), false);
  assert.equal(sms.secretsMasked >= 1, true);
  const mail = A.analyze('mailto:ali@example.com?subject=hi&body=open https://example.com/x?token=SECRET123');
  assert.equal(mail.maskedContent.includes('SECRET123'), false);
  assert.equal(mail.defangedContent.includes('SECRET123'), false);
  assert.equal(mail.secretsMasked >= 1, true);
});

check('"@" trick finding never echoes the embedded password', () => {
  const res = A.analyze('https://admin:TopSecret123@evil.example/login');
  const rule = res.rules.find(r => r.id === 'at_trick');
  assert.equal(Boolean(rule), true);
  assert.equal(rule.reason.includes('TopSecret123'), false);
  assert.equal(rule.evidence.includes('TopSecret123'), false);
  assert.equal(res.maskedContent.includes('TopSecret123'), false);
});

console.log('\n=== 3. Standalone HTML Security Audit ===');
const html = fs.readFileSync(path.join(rootDir, 'qr_security_checker.html'), 'utf8');
const appTemplate = fs.readFileSync(path.join(rootDir, 'src', 'app_template.html'), 'utf8');

check('Strict CSP with connect-src none is present', () => {
  assert.equal(html.includes("connect-src 'none'"), true);
  assert.equal(html.includes("default-src 'none'"), true);
});

check('App UI code contains ZERO innerHTML, outerHTML, document.write, or eval', () => {
  const forbidden = [/\.innerHTML\s*=/, /\.outerHTML\s*=/, /document\.write\s*\(/, /\beval\s*\(/, /new\s+Function\s*\(/];
  for (const re of forbidden) {
    assert.equal(re.test(appTemplate), false, `Found forbidden sink ${re} in app_template.html`);
  }
});

check('Standalone HTML contains zero external CDN/script/font URLs', () => {
  assert.equal(/<(?:script|link|img)[^>]+(?:src|href)=["']https?:/i.test(html), false);
});

check('Standalone HTML embeds jsQR and QRAnalyzer cleanly', () => {
  assert.equal(html.includes('/* __INLINE_JSQR__ */'), false);
  assert.equal(html.includes('/* __INLINE_ANALYZER__ */'), false);
  assert.equal(html.includes('window.QRAnalyzer'), true);
  assert.equal(html.includes('jsQR'), true);
});

check('index.html (GitHub Pages) is identical to the standalone build', () => {
  const indexHtml = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  assert.equal(indexHtml, html);
});

console.log(`\nSUMMARY: ${passed} passed, ${failed} failed (total ${passed + failed})`);
if (failed > 0) process.exit(1);
