import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { ipaeSimPlugin } from './bolt/vite-plugin.ts';

// https://vite.dev/config/
// The host names bolt.new / StackBlitz previews reach the dev server with.
// Vite answers 403 "Blocked request. This host is not allowed" to any name it
// does not know, which the preview shows as a blank page: they are allowed
// here whatever the mode, local names stay allowed as always.
const PREVIEW_HOSTS = ['.webcontainer-api.io', '.webcontainer.io', '.stackblitz.io', '.staticblitz.com', '.bolt.host', '.bolt.new'];

export default defineConfig({
  // ipaeSimPlugin serves the virtual bench (bolt/) when the app runs with
  // `--mode sim` (npm run dev:sim), IPAE_SIM=1, or inside bolt.new /
  // StackBlitz; otherwise it stays out of the way (see bolt/README.md).
  plugins: [react(), tailwindcss(), ipaeSimPlugin()],
  server: { allowedHosts: PREVIEW_HOSTS },
  preview: { allowedHosts: PREVIEW_HOSTS },
  optimizeDeps: {
    exclude: ['lucide-react'],
  },
});
