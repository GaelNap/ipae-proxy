import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { ipaeSimPlugin } from './bolt/vite-plugin';

// https://vitejs.dev/config/
export default defineConfig({
  // ipaeSimPlugin serves the virtual bench (bolt/) under /__ipae when the app
  // runs with `--mode sim` (npm run dev:sim), IPAE_SIM=1, or inside bolt.new /
  // StackBlitz; otherwise it stays out of the way (see bolt/README.md).
  plugins: [react(), ipaeSimPlugin()],
  optimizeDeps: {
    exclude: ['lucide-react'],
  },
});
