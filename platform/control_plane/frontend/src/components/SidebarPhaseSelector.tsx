import { Popover } from '@base-ui/react/popover';
import { Activity, Blocks, ClipboardList, Scale, ShieldCheck, SlidersHorizontal, X } from 'lucide-react';
import { ALL_SIDEBAR_PHASES, SIDEBAR_PHASES } from '@/lib/sidebarPhases';
import type { SidebarPhase } from '@/lib/sidebarPhases';
import { Button } from '@/components/ui/button';

const phaseIcons = { plan: ClipboardList, build: Blocks, secure: ShieldCheck, operate: Activity, govern: Scale };

type Props = {
  collapsed: boolean;
  visiblePhases: SidebarPhase[];
  onChange: (phases: SidebarPhase[]) => void;
};

export default function SidebarPhaseSelector({ collapsed, visiblePhases, onChange }: Props) {
  const toggle = (id: SidebarPhase) => onChange(
    ALL_SIDEBAR_PHASES.filter(phase => phase === id ? !visiblePhases.includes(id) : visiblePhases.includes(phase)),
  );

  return (
    <Popover.Root>
      <Popover.Trigger
        render={<Button variant="outline" />}
        aria-label="Choose sidebar phases"
        title="Choose sidebar phases"
        className={`h-9 ${collapsed ? 'w-9 p-0' : 'w-full justify-start gap-2 px-3'} border-sidebar-border bg-sidebar text-sidebar-foreground`}
      >
        <SlidersHorizontal className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        {!collapsed && <>
          <span className="flex-1 text-left text-xs font-medium">Visible phases</span>
          <span className="text-xs tabular-nums text-muted-foreground">{visiblePhases.length}/{SIDEBAR_PHASES.length}</span>
        </>}
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner side="right" align="start" sideOffset={12} collisionPadding={12} className="z-50">
          <Popover.Popup className="w-72 max-w-[calc(100vw-1.5rem)] rounded-xl border border-border bg-popover p-4 text-popover-foreground shadow-xl outline-none">
            <div className="flex items-center justify-between gap-2">
              <Popover.Title className="text-sm font-semibold">Sidebar phases</Popover.Title>
              <Popover.Close render={<Button variant="ghost" size="icon-sm" />} aria-label="Close phase settings">
                <X className="size-4" aria-hidden="true" />
              </Popover.Close>
            </div>
            <Popover.Description className="mt-1 text-xs text-muted-foreground">Choose which phases appear in your sidebar.</Popover.Description>
            <div className="mt-3 space-y-1">
              {SIDEBAR_PHASES.map(phase => {
                const Icon = phaseIcons[phase.id];
                const checked = visiblePhases.includes(phase.id);
                return (
                  <button key={phase.id} type="button" role="switch" aria-label={`Show ${phase.label}`} aria-checked={checked} onClick={() => toggle(phase.id)} className="flex w-full cursor-pointer items-center gap-3 rounded-lg px-2 py-2.5 text-left outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring">
                    <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium">{phase.label}</span>
                      <span className="block text-xs text-muted-foreground">{phase.description}</span>
                    </span>
                    <span aria-hidden="true" className={`flex h-5 w-9 shrink-0 items-center rounded-full border border-transparent p-0.5 transition-colors ${checked ? 'bg-primary' : 'bg-muted-foreground/30'}`}>
                      <span className={`size-3.5 rounded-full shadow-sm transition-transform ${checked ? 'translate-x-4 bg-primary-foreground' : 'translate-x-0 bg-popover'}`} />
                    </span>
                  </button>
                );
              })}
            </div>
            <div className="mt-3 border-t border-border pt-3">
              <Button variant="outline" size="sm" className="w-full" disabled={visiblePhases.length === SIDEBAR_PHASES.length} onClick={() => onChange([...ALL_SIDEBAR_PHASES])}>Show all phases</Button>
            </div>
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}
