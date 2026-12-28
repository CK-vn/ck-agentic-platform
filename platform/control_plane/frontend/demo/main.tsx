import { createRoot } from 'react-dom/client';
import api from '../src/api/client';
import CodingPilotPanel from '../src/components/govern/coding-pilot/CodingPilotPanel';
import { Button } from '../src/components/ui/button';
import { UserContext } from '../src/contexts/UserContext';
import '../src/index.css';

const identities = {
  developer: { email: 'developer@synthetic.example', role: 'viewer', role_level: 0, can_deploy: false },
  operator: { email: 'operator@synthetic.example', role: 'operator', role_level: 1, can_deploy: false },
};
type Persona = keyof typeof identities;
const labels = { developer: 'Developer', operator: 'Operator' };
const persona: Persona = new URLSearchParams(window.location.search).get('role') === 'operator'
  ? 'operator' : 'developer';
api.defaults.headers.common['X-CK-Demo-Role'] = persona;

function Demo() {
  return (
    <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-8">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900">Agentic Coding</h1>
          <p className="mt-1 text-sm text-slate-600">Local demo with synthetic identities and model responses</p>
        </div>
        <div role="group" aria-label="Demo identity" className="flex gap-2">
          {(['developer', 'operator'] as const).map(role => (
            <Button key={role} size="sm" variant={persona === role ? 'default' : 'outline'}
              aria-pressed={persona === role} onClick={() => window.location.assign(`?role=${role}`)}>
              {labels[role]}
            </Button>
          ))}
        </div>
      </header>
      <UserContext.Provider value={{ user: identities[persona], isLoading: false, switchUser: () => {} }}>
        <CodingPilotPanel key={persona} />
      </UserContext.Provider>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<Demo />);
