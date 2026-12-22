import { describe, expect, it } from 'vitest';
import { ALL_SIDEBAR_PHASES, parseSidebarPhases } from './sidebarPhases';

describe('sidebar phase preferences', () => {
  it('shows every phase for a new browser', () => {
    expect(parseSidebarPhases(null)).toEqual(ALL_SIDEBAR_PHASES);
  });

  it('restores a saved subset in navigation order', () => {
    expect(parseSidebarPhases('["govern","secure","build"]')).toEqual(['build', 'secure', 'govern']);
  });

  it('preserves deliberately hiding all phases', () => {
    expect(parseSidebarPhases('[]')).toEqual([]);
  });

  it('ignores unknown phases and duplicate entries in a usable saved selection', () => {
    expect(parseSidebarPhases('["secure","future-phase","secure",false]')).toEqual(['secure']);
  });

  it.each(['broken-json', 'null', '{}', 'true', '["retired-phase"]'])('recovers from invalid preferences: %s', raw => {
    expect(parseSidebarPhases(raw)).toEqual(ALL_SIDEBAR_PHASES);
  });
});
