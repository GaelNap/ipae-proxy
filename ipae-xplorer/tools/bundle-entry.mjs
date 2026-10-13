/**
 * Bundles a TypeScript entry of tools/ into one ESM file Node can import:
 * the check scripts (check-samples.mjs, check-sim.mjs) run the app's parser,
 * analyzers and virtual bench outside the browser this way.
 *
 * The bundler is Rolldown, the one Vite 8 is built on. It is resolved
 * through Vite, so it is always the copy Vite installed and nothing more
 * has to be installed. Vite's `?raw` imports (the app reads its ASN.1
 * schemas that way) are served by a small plugin, as Vite serves them: the
 * file's text as the default export.
 */
import { readFileSync } from 'fs';
import { createRequire } from 'module';
import { pathToFileURL } from 'url';

/** `import text from './file?raw'`: the file's content as a string, like Vite. */
const rawPlugin = {
  name: 'ipae-raw',
  load(id) {
    if (!id.endsWith('?raw')) return null;
    return `export default ${JSON.stringify(readFileSync(id.slice(0, -'?raw'.length), 'utf8'))};`;
  },
};

/** Rolldown as Vite sees it: Vite 8 depends on it, the project does not have to. */
async function loadRolldown(projectRoot) {
  const fromProject = createRequire(`${projectRoot}/`);
  let viteEntry;
  try {
    viteEntry = fromProject.resolve('vite');
  } catch {
    throw new Error(`vite is not installed in ${projectRoot}: run npm install first`);
  }
  const rolldownEntry = createRequire(viteEntry).resolve('rolldown');
  return import(pathToFileURL(rolldownEntry).href);
}

/**
 * Writes the bundle of `entry` to `outfile`.
 * @param {string} projectRoot the folder whose node_modules holds vite (ipae-xplorer/ or the repository root)
 * @param {string} entry absolute path of the .ts entry
 * @param {string} outfile absolute path of the .mjs to write
 */
export async function bundleEntry(projectRoot, entry, outfile) {
  const { build } = await loadRolldown(projectRoot);
  await build({
    input: entry,
    platform: 'node',
    plugins: [rawPlugin],
    logLevel: 'warn',
    // One file even if an entry gains a dynamic import(), as esbuild produced.
    output: { file: outfile, format: 'esm', codeSplitting: false },
  });
}
