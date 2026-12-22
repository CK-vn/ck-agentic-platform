import { useSyncExternalStore } from 'react';

export type Theme = 'light' | 'dark' | 'system';
export const THEME_KEY = 'ck-theme';
const media = window.matchMedia('(prefers-color-scheme: dark)');
const listeners = new Set<() => void>();
const validTheme = (value: string | null): Theme =>
  value === 'light' || value === 'dark' ? value : 'system';
let theme: Theme = 'system';
try { theme = validTheme(localStorage.getItem(THEME_KEY)); } catch { /* Storage may be disabled. */ }

function applyTheme() {
  const dark = theme === 'dark' || (theme === 'system' && media.matches);
  document.documentElement.classList.toggle('dark', dark);
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
}
function notify() {
  applyTheme();
  listeners.forEach(listener => listener());
}
applyTheme();
media.addEventListener('change', notify);
window.addEventListener('storage', event => {
  if (event.key === THEME_KEY || event.key === null) {
    theme = validTheme(event.newValue);
    notify();
  }
});

export function setTheme(value: Theme) {
  theme = value;
  try { localStorage.setItem(THEME_KEY, value); } catch { /* Keep the in-memory preference. */ }
  notify();
}
const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};
export function useTheme() {
  return useSyncExternalStore(subscribe, () => theme);
}
