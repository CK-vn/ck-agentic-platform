import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { KiroProfilePolicy } from '../api/codingPilot';
import { KiroPolicyView } from '../components/govern/coding-pilot/KiroPolicyView';

const html = (policy: KiroProfilePolicy) => renderToStaticMarkup(createElement(KiroPolicyView, { policy }));

describe('Kiro profile policy view', () => {
  it('does not present a vendor observation as something the device applied', () => {
    const shown = html({ state: 'observed', region: 'eu-central-1', enforcing_revision: 6, latest_revision: 6 });
    expect(shown).toContain('enforcing revision 6 in eu-central-1');
    expect(shown).toContain('Not verified on this device');
    expect(shown).toContain('native route');
    expect(shown).not.toContain('not yet enforced');
  });

  it('shows a newer publish that is not yet enforced', () => {
    const shown = html({ state: 'observed', region: 'us-east-1', enforcing_revision: 6, latest_revision: 7 });
    expect(shown).toContain('Revision 7 is published but not yet enforced');
  });

  it('gives the reason instead of a revision when the profile was not observed', () => {
    const shown = html({ state: 'unavailable', reason: 'http_403' });
    expect(shown).toContain('http 403');
    expect(shown).not.toContain('enforcing revision');
    expect(shown).toContain('Not verified on this device');
  });
});
