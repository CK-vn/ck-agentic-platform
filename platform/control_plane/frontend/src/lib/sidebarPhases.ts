export const SIDEBAR_PHASES = [
  { id: 'plan', label: 'Plan', description: 'Strategy and readiness' },
  { id: 'build', label: 'Build', description: 'Applications and agents' },
  { id: 'secure', label: 'Secure', description: 'Access and guardrails' },
  { id: 'operate', label: 'Operate', description: 'Deployments and monitoring' },
  { id: 'govern', label: 'Govern', description: 'Risk and compliance' },
] as const;

export type SidebarPhase = typeof SIDEBAR_PHASES[number]['id'];
export const SIDEBAR_PHASES_KEY = 'ck-sidebar-phases';
export const ALL_SIDEBAR_PHASES: SidebarPhase[] = SIDEBAR_PHASES.map(phase => phase.id);

/** Keep an intentional empty selection, and recover safely from stale/corrupt preferences. */
export function parseSidebarPhases(raw: string | null): SidebarPhase[] {
  if (raw === null) return [...ALL_SIDEBAR_PHASES];
  try {
    const value: unknown = JSON.parse(raw);
    if (Array.isArray(value)) {
      if (value.length === 0) return [];
      const valid = ALL_SIDEBAR_PHASES.filter(id => value.includes(id));
      if (valid.length > 0) return valid;
    }
  } catch { /* Restore the default selection. */ }
  return [...ALL_SIDEBAR_PHASES];
}
