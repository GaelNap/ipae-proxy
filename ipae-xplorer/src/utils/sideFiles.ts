/**
 * Configuration files kept "on the side" of the application: servers.ini
 * (server names for IP addresses) and asn1-workflow.ini (the expected ASN.1
 * workflow). They live in the application folder — the `public/` folder in
 * development, next to index.html in the built application — and are read
 * when a tab needs them. A file picked by hand in the UI takes over and is
 * remembered in the browser for the next sessions.
 */
import { useCallback, useEffect, useState } from 'react';

export type SideFileSource = 'folder' | 'picked' | 'none';

export interface SideFileState {
  /** File content; empty when there is none. */
  text: string;
  source: SideFileSource;
  /** Name of the file the content came from. */
  fileName: string;
  /** Why the application-folder file could not be read, if so. */
  error: string;
  loading: boolean;
}

export interface SideFile extends SideFileState {
  /** Lets the user pick the file by hand; it then replaces the application-folder one. */
  pick: () => Promise<void>;
  /** Forgets the picked file and reads the application-folder one again. */
  reload: () => Promise<void>;
}

const storageKey = (name: string) => `ipaexplorer.sidefile.${name}`;

/** Reads a file from the application folder; null when it is not there. */
export async function fetchSideFile(name: string): Promise<{ text: string } | { error: string } | null> {
  const url = `${import.meta.env.BASE_URL}${name}`;
  try {
    const response = await fetch(url, { cache: 'no-store' });
    if (response.status === 404) return null;
    if (!response.ok) return { error: `${name}: HTTP ${response.status}` };
    // The development server answers index.html for a file that is not there.
    if ((response.headers.get('content-type') ?? '').includes('text/html')) return null;
    const text = await response.text();
    if (/^\s*<!doctype html/i.test(text) || /^\s*<html/i.test(text)) return null;
    return { text };
  } catch (err) {
    return { error: `${name}: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function readPicked(name: string): { text: string; fileName: string } | null {
  try {
    const raw = localStorage.getItem(storageKey(name));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { text?: unknown; fileName?: unknown };
    if (typeof parsed.text !== 'string') return null;
    return { text: parsed.text, fileName: typeof parsed.fileName === 'string' ? parsed.fileName : name };
  } catch {
    return null;
  }
}

function writePicked(name: string, value: { text: string; fileName: string } | null): void {
  try {
    if (value) localStorage.setItem(storageKey(name), JSON.stringify(value));
    else localStorage.removeItem(storageKey(name));
  } catch {
    // Storage unavailable: the picked file still applies to this session.
  }
}

/** Opens a file picker for a text / INI file and returns its content. */
async function pickTextFile(): Promise<{ text: string; fileName: string } | null> {
  if ('showOpenFilePicker' in window) {
    try {
      const [handle] = await (window as Window).showOpenFilePicker({
        types: [{ description: 'INI / text file', accept: { 'text/plain': ['.ini', '.txt', '.cfg', '.conf'] } }],
      });
      const file = await handle.getFile();
      return { text: await file.text(), fileName: file.name };
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return null;
      console.warn('showOpenFilePicker failed, falling back to input:', err);
    }
  }
  return new Promise(resolve => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.ini,.txt,.cfg,.conf,text/plain';
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) {
        resolve(null);
        return;
      }
      file.text().then(text => resolve({ text, fileName: file.name })).catch(() => resolve(null));
    };
    input.click();
  });
}

export function useSideFile(name: string): SideFile {
  const [state, setState] = useState<SideFileState>({ text: '', source: 'none', fileName: '', error: '', loading: true });

  const loadFromFolder = useCallback(async () => {
    setState(s => ({ ...s, loading: true }));
    const result = await fetchSideFile(name);
    if (result === null) {
      setState({ text: '', source: 'none', fileName: '', error: '', loading: false });
    } else if ('error' in result) {
      setState({ text: '', source: 'none', fileName: '', error: result.error, loading: false });
    } else {
      setState({ text: result.text, source: 'folder', fileName: name, error: '', loading: false });
    }
  }, [name]);

  useEffect(() => {
    const picked = readPicked(name);
    if (picked) {
      setState({ text: picked.text, source: 'picked', fileName: picked.fileName, error: '', loading: false });
      return;
    }
    void loadFromFolder();
  }, [name, loadFromFolder]);

  const pick = useCallback(async () => {
    const picked = await pickTextFile();
    if (!picked) return;
    writePicked(name, picked);
    setState({ text: picked.text, source: 'picked', fileName: picked.fileName, error: '', loading: false });
  }, [name]);

  const reload = useCallback(async () => {
    writePicked(name, null);
    await loadFromFolder();
  }, [name, loadFromFolder]);

  return { ...state, pick, reload };
}
