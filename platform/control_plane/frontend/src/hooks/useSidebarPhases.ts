import { useEffect, useState } from 'react';
import { ALL_SIDEBAR_PHASES, parseSidebarPhases, SIDEBAR_PHASES_KEY } from '@/lib/sidebarPhases';

export function useSidebarPhases() {
  const [visiblePhases, setVisiblePhases] = useState(() => {
    try { return parseSidebarPhases(localStorage.getItem(SIDEBAR_PHASES_KEY)); }
    catch { return [...ALL_SIDEBAR_PHASES]; }
  });

  useEffect(() => {
    try { localStorage.setItem(SIDEBAR_PHASES_KEY, JSON.stringify(visiblePhases)); }
    catch { /* Keep preferences in memory when browser storage is unavailable. */ }
  }, [visiblePhases]);

  useEffect(() => {
    const sync = (event: StorageEvent) => {
      try {
        if (event.storageArea === localStorage && (event.key === SIDEBAR_PHASES_KEY || event.key === null)) {
          setVisiblePhases(parseSidebarPhases(event.newValue));
        }
      } catch { /* Storage may be disabled by the browser. */ }
    };
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  }, []);

  return { visiblePhases, setVisiblePhases };
}
