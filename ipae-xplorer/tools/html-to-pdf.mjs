#!/usr/bin/env node
/**
 * Renders an HTML document to PDF with Chromium (Playwright), for the two
 * guides in docs/:
 *
 *   node tools/html-to-pdf.mjs docs/step-by-step-guide.html docs/step-by-step-guide.pdf "Title in the footer"
 *
 * Playwright is looked up in the project (npm install -D playwright), then in
 * the global node modules (npm root -g). The browsers it needs are found
 * through PLAYWRIGHT_BROWSERS_PATH, or downloaded once with
 * "npx playwright install chromium".
 */
import { createRequire } from 'module';
import { execSync } from 'child_process';
import { resolve, dirname } from 'path';
import { pathToFileURL, fileURLToPath } from 'url';
import { existsSync } from 'fs';

const [, , input, output, footerTitle = ''] = process.argv;
if (!input || !output) {
  console.error('usage: node tools/html-to-pdf.mjs <input.html> <output.pdf> [footer title]');
  process.exit(2);
}

function loadPlaywright() {
  const candidates = [resolve(dirname(fileURLToPath(import.meta.url)), '..'), process.cwd()];
  try {
    candidates.push(execSync('npm root -g', { encoding: 'utf8' }).trim());
  } catch {
    // no npm: the project copy is the only option
  }
  for (const base of candidates) {
    try {
      const require = createRequire(base.endsWith('/') ? base : `${base}/`);
      return require('playwright');
    } catch {
      // try the next place
    }
  }
  throw new Error('playwright not found: npm install -D playwright (or install it globally)');
}

const { chromium } = loadPlaywright();
const inputPath = resolve(input);
if (!existsSync(inputPath)) {
  console.error(`no such file: ${inputPath}`);
  process.exit(2);
}

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.goto(pathToFileURL(inputPath).href, { waitUntil: 'networkidle' });
  // Images and fonts settle before printing.
  await page.evaluate(() => document.fonts.ready);
  await page.pdf({
    path: resolve(output),
    format: 'A4',
    printBackground: true,
    displayHeaderFooter: true,
    headerTemplate: '<span></span>',
    footerTemplate: `<div style="width:100%;font-size:8px;color:#6b7290;font-family:Inter,Arial,sans-serif;padding:0 18mm;display:flex;justify-content:space-between;">
      <span>${footerTitle.replace(/</g, '&lt;')}</span>
      <span>page <span class="pageNumber"></span> / <span class="totalPages"></span></span>
    </div>`,
    margin: { top: '16mm', bottom: '18mm', left: '16mm', right: '16mm' },
  });
  console.log(`written ${resolve(output)}`);
} finally {
  await browser.close();
}
