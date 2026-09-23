#!/usr/bin/env node
/**
 * Opens the application in headless Chromium, loads the sample logs and
 * takes one screenshot per tab into docs/screenshots/ (1440×900). Used for
 * the guides and as a smoke test: the script fails when the page logs an
 * error to the console or when a tab does not show the text it should.
 *
 *   node tools/screenshot-tabs.mjs [--url http://localhost:5173] [--out docs/screenshots]
 *
 * Without --url the script starts "vite preview" on the built dist/ folder
 * (run "npm run build" first) on a free port and stops it at the end.
 */
import { createRequire } from 'module';
import { execSync, spawn } from 'child_process';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { mkdirSync, existsSync } from 'fs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const outDir = resolve(root, opt('--out', 'docs/screenshots'));
mkdirSync(outDir, { recursive: true });

function loadPlaywright() {
  const candidates = [root, process.cwd()];
  try {
    candidates.push(execSync('npm root -g', { encoding: 'utf8' }).trim());
  } catch {
    // no npm
  }
  for (const base of candidates) {
    try {
      return createRequire(`${base}/`)('playwright');
    } catch {
      // next
    }
  }
  throw new Error('playwright not found: npm install -D playwright (or install it globally)');
}

let url = opt('--url', '');
let server = null;
if (!url) {
  if (!existsSync(resolve(root, 'dist/index.html'))) {
    console.error('dist/ is missing: run "npm run build" first, or pass --url of a running dev server');
    process.exit(2);
  }
  const port = 4173 + Math.floor(Math.random() * 200);
  server = spawn('npx', ['vite', 'preview', '--port', String(port), '--strictPort'], { cwd: root, stdio: 'ignore' });
  url = `http://localhost:${port}`;
  // Wait for the server.
  const deadline = Date.now() + 20000;
  let up = false;
  while (Date.now() < deadline && !up) {
    try {
      const r = await fetch(url);
      up = r.ok;
    } catch {
      await new Promise(r => setTimeout(r, 300));
    }
  }
  if (!up) {
    server.kill();
    console.error('vite preview did not start');
    process.exit(1);
  }
}

/** Tab label → screenshot name → a text that must be visible once the samples are loaded. */
const TABS = [
  { label: 'Log events', file: 'events', expect: /event/i },
  { label: 'IPAe (modem)', file: 'modem', expect: /channel/i },
  { label: 'Proxy (network)', file: 'proxy', expect: /TLS/ },
  { label: 'HTTP / ESipa', file: 'http', expect: /getEimPackage|GetEimPackage/i },
  { label: 'Timeline', file: 'timeline', expect: /MODEM|PROXY/ },
  { label: 'APDU exchanges', file: 'apdu', expect: /FETCH|TERMINAL PROFILE/ },
  { label: 'Session overview', file: 'overview', expect: /OPEN CHANNEL|Open channels/ },
  { label: 'TLS parser', file: 'tls', expect: /TLS/ },
  { label: 'ASN.1 parser', file: 'asn1', expect: /ASN\.1|SGP\.32/ },
];

const { chromium } = loadPlaywright();
const browser = await chromium.launch();
const errors = [];
let failures = 0;
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  page.on('console', msg => {
    // A resource that could not be fetched (the Google Fonts import behind a
    // firewall, for instance) is the network's business, not the page's.
    if (msg.type() === 'error' && !/Failed to load resource/.test(msg.text())) errors.push(msg.text());
  });
  page.on('pageerror', err => errors.push(String(err)));
  await page.goto(url, { waitUntil: 'networkidle' });
  await page.screenshot({ path: resolve(outDir, 'empty.png') });

  const input = page.locator('[data-testid="log-file-input"]');
  await input.setInputFiles([resolve(root, 'samples/modem.jsonl'), resolve(root, 'samples/proxy.jsonl')]);
  await page.waitForTimeout(1500);
  await page.screenshot({ path: resolve(outDir, 'loaded.png') });

  for (const tab of TABS) {
    await page.getByRole('button', { name: tab.label, exact: true }).click();
    await page.waitForTimeout(800);
    const text = await page.locator('body').innerText();
    const ok = tab.expect.test(text);
    if (!ok) failures++;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${tab.label}`);
    await page.screenshot({ path: resolve(outDir, `${tab.file}.png`) });
    // A second shot with the first compact line unfolded, for the guides.
    // Inactive tabs stay in the DOM (hidden), so only a visible row counts.
    const row = page.locator('[data-event-key]:visible').first();
    if (await row.count()) {
      await row.click();
      await page.waitForTimeout(500);
      await page.screenshot({ path: resolve(outDir, `${tab.file}-unfolded.png`) });
      await row.click();
    }
  }
} finally {
  await browser.close();
  if (server) server.kill();
}

if (errors.length > 0) {
  console.error(`console errors:\n${errors.join('\n')}`);
}
if (failures > 0 || errors.length > 0) process.exit(1);
console.log(`screenshots written to ${outDir}`);
