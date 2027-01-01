import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const templatePath = path.join(__dirname, 'src', 'app_template.html');
const jsqrPath = path.join(__dirname, 'vendor', 'jsQR.min.js');
const analyzerPath = path.join(__dirname, 'src', 'analyzer.js');
const outPath = path.join(__dirname, 'qr_security_checker.html');
// GitHub Pages serves index.html — write the same build there too so
// the live site can never drift behind qr_security_checker.html.
const indexPath = path.join(__dirname, 'index.html');

const escapeScriptEnd = (code) => code.replace(/<\/script/gi, '<\\/script');

const template = fs.readFileSync(templatePath, 'utf8');
const jsqr = fs.readFileSync(jsqrPath, 'utf8');
const analyzer = fs.readFileSync(analyzerPath, 'utf8');

if (!template.includes('/* __INLINE_JSQR__ */') || !template.includes('/* __INLINE_ANALYZER__ */')) {
  throw new Error('Build markers missing from app_template.html');
}

const output = template
  .replace('/* __INLINE_JSQR__ */', () => escapeScriptEnd(jsqr))
  .replace('/* __INLINE_ANALYZER__ */', () => escapeScriptEnd(analyzer));

fs.writeFileSync(outPath, output, 'utf8');
fs.writeFileSync(indexPath, output, 'utf8');
const sizeKb = (Buffer.byteLength(output, 'utf8') / 1024).toFixed(1);
console.log(`Built standalone app: ${outPath} + ${indexPath} (${sizeKb} KB)`);
