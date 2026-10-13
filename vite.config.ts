import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { ipaeSimPlugin } from './ipae-xplorer/bolt/vite-plugin.ts';

// The repository as one Vite project, for bolt.new and StackBlitz: their
// importers and assistants run `npm install` then `npm run dev` at the root,
// so the root carries the app's dependencies (package.json, kept in step by
// ipae-xplorer/tools/sync-root-package.mjs) and this config serves the app
// from ipae-xplorer/. ipae-xplorer/vite.config.ts is the same configuration
// for a run from inside that folder.

// The host names bolt.new / StackBlitz previews reach the dev server with.
// Vite answers 403 "Blocked request. This host is not allowed" to any name it
// does not know, which the preview shows as a blank page.
const PREVIEW_HOSTS = ['.webcontainer-api.io', '.webcontainer.io', '.stackblitz.io', '.staticblitz.com', '.bolt.host', '.bolt.new'];

export default defineConfig({
  root: 'ipae-xplorer',
  plugins: [react(), tailwindcss(), ipaeSimPlugin()],
  server: { allowedHosts: PREVIEW_HOSTS },
  preview: { allowedHosts: PREVIEW_HOSTS },
  optimizeDeps: {
    exclude: ['lucide-react'],
  },
});
