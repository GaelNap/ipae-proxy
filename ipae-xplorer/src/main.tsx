import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { BoltPanel } from '../bolt/ui/BoltPanel.tsx';
import { installBrowserBench } from '../bolt/browser/browserBench.ts';
import './index.css';

// The ipae-sim Vite plugin (bolt/vite-plugin.ts) sets VITE_IPAE_SIM when it
// serves the virtual bench: the control panel is then mounted beside the app.
const virtualBench = import.meta.env.VITE_IPAE_SIM === '1';
if (virtualBench) installBrowserBench();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
    {virtualBench && <BoltPanel />}
  </StrictMode>
);
