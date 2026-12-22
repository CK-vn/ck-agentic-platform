import { Monitor, Moon, Sun } from 'lucide-react';
import { setTheme, useTheme } from '@/lib/theme';
import type { Theme } from '@/lib/theme';

export default function ThemeSelector() {
  const theme = useTheme();
  const Icon = theme === 'system' ? Monitor : theme === 'dark' ? Moon : Sun;
  return (
    <label className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-2 py-1.5 text-sm text-foreground focus-within:ring-2 focus-within:ring-ring">
      <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      <span className="sr-only">Color theme</span>
      <select className="min-w-0 cursor-pointer bg-transparent text-sm outline-none" value={theme} onChange={event => setTheme(event.target.value as Theme)}>
        <option value="light">Light</option>
        <option value="dark">Dark</option>
        <option value="system">System</option>
      </select>
    </label>
  );
}
