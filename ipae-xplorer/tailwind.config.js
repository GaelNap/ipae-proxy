import { fileURLToPath } from 'node:url';

// The content globs are anchored to this file, not to the working directory:
// Tailwind resolves relative globs against process.cwd(), which is the
// repository root when the app runs from there (bolt.new, StackBlitz), and
// nothing would be scanned — the page would come out unstyled.
const here = (relative) => fileURLToPath(new URL(relative, import.meta.url));

/** @type {import('tailwindcss').Config} */
export default {
  content: [here('./index.html'), here('./src/**/*.{js,ts,jsx,tsx}'), here('./bolt/ui/**/*.{ts,tsx}')],
  theme: {
    extend: {},
  },
  plugins: [],
};
