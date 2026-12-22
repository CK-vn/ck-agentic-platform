import { beforeEach, afterEach, expect, it, vi } from 'vitest';

let stored: string | null;
let dark: boolean;
let systemDark: boolean;
let mediaChanged: () => void;
let storageChanged: (event: { key: string | null; newValue: string | null }) => void;
let blocked: boolean;
let root: { classList: { toggle: ReturnType<typeof vi.fn> }; style: { colorScheme: string } };

beforeEach(() => {
  vi.resetModules();
  stored = null;
  dark = false;
  systemDark = false;
  blocked = false;
  root = { classList: { toggle: vi.fn((_name, value) => { dark = value; }) }, style: { colorScheme: '' } };
  vi.stubGlobal('document', { documentElement: root });
  vi.stubGlobal('localStorage', {
    getItem: () => { if (blocked) throw new Error('blocked'); return stored; },
    setItem: (_key: string, value: string) => { if (blocked) throw new Error('blocked'); stored = value; },
  });
  vi.stubGlobal('window', {
    matchMedia: () => ({ get matches() { return systemDark; }, addEventListener: (_event: string, callback: () => void) => { mediaChanged = callback; } }),
    addEventListener: (_event: string, callback: typeof storageChanged) => { storageChanged = callback; },
  });
});
afterEach(() => vi.unstubAllGlobals());

it('uses the OS preference by default and follows changes', async () => {
  systemDark = true;
  await import('./theme');
  expect(dark).toBe(true);
  expect(root.style.colorScheme).toBe('dark');
  systemDark = false;
  mediaChanged();
  expect(dark).toBe(false);
});

it('restores an explicit preference and ignores OS changes', async () => {
  stored = 'dark';
  await import('./theme');
  expect(dark).toBe(true);
  mediaChanged();
  expect(dark).toBe(true);
});

it('saves changes and can return to the system setting', async () => {
  const { setTheme } = await import('./theme');
  setTheme('dark');
  expect(stored).toBe('dark');
  expect(dark).toBe(true);
  setTheme('light');
  expect(dark).toBe(false);
  systemDark = true;
  setTheme('system');
  expect(stored).toBe('system');
  expect(dark).toBe(true);
});

it('synchronizes other tabs and resets after storage is cleared', async () => {
  await import('./theme');
  storageChanged({ key: 'ck-theme', newValue: 'dark' });
  expect(dark).toBe(true);
  storageChanged({ key: 'unrelated', newValue: 'light' });
  expect(dark).toBe(true);
  storageChanged({ key: null, newValue: null });
  expect(dark).toBe(false);
});

it('falls back to system for invalid stored settings', async () => {
  stored = 'invalid';
  systemDark = true;
  await import('./theme');
  expect(dark).toBe(true);
});

it('still switches themes when storage is unavailable', async () => {
  blocked = true;
  const { setTheme } = await import('./theme');
  setTheme('dark');
  expect(dark).toBe(true);
  setTheme('light');
  expect(dark).toBe(false);
});
