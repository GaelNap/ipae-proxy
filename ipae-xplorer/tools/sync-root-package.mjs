#!/usr/bin/env node
/**
 * Keeps the repository root's package.json in step with ipae-xplorer/package.json.
 *
 * The root package.json makes the whole repository one Vite project for
 * bolt.new and StackBlitz (their importers and assistants expect `npm install`
 * then `npm run dev` at the root): its vite.config.ts points at ipae-xplorer/
 * and its dependencies must be exactly the app's. This script copies the
 * app's engines, dependencies and devDependencies into the root file.
 *
 *   node tools/sync-root-package.mjs          # rewrite the root package.json
 *   node tools/sync-root-package.mjs --check  # exit 1 when it is out of step
 *   npm run check:root
 */
import { readFileSync, writeFileSync } from 'fs';
import { dirname, resolve } from 'path';
import { fileURLToPath } from 'url';

const app = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const rootFile = resolve(app, '..', 'package.json');
const appPkg = JSON.parse(readFileSync(resolve(app, 'package.json'), 'utf8'));
const rootPkg = JSON.parse(readFileSync(rootFile, 'utf8'));

const next = { ...rootPkg, engines: appPkg.engines, dependencies: appPkg.dependencies ?? {}, devDependencies: appPkg.devDependencies ?? {} };
const before = JSON.stringify(rootPkg, null, 2);
const after = JSON.stringify(next, null, 2);

if (process.argv.includes('--check')) {
  if (before === after) {
    console.log('root package.json is in step with ipae-xplorer/package.json');
    process.exit(0);
  }
  console.error('root package.json is out of step with ipae-xplorer/package.json: run `npm run sync:root` in ipae-xplorer/ and commit the result (then `npm install` at the root to refresh its lockfile)');
  process.exit(1);
}
writeFileSync(rootFile, `${after}\n`);
console.log(`wrote ${rootFile}`);
