import { fileURLToPath } from 'node:url';

// The Tailwind config is named explicitly: the plugin would otherwise look for
// it in the working directory, which is not this folder when the app runs
// from the repository root (bolt.new, StackBlitz).
export default {
  plugins: {
    tailwindcss: { config: fileURLToPath(new URL('./tailwind.config.js', import.meta.url)) },
    autoprefixer: {},
  },
};
