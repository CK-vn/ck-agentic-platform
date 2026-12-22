/**
 * PolicyTools — version history, comparison and import/export for Cedar policies.
 *
 * None of the three has a backing source yet, so each tab says so. Removed: sample
 * versions with invented authors and dates, hard-coded Cedar text offered for comparison,
 * and import/export buttons that only raised "coming soon" dialogs. Policy create/edit
 * and the Audit Trail are separate, real surfaces.
 */

import { useState } from 'react';
import { NotConfiguredPanel } from '../secure/SourceState';

type ToolTab = 'history' | 'compare' | 'import-export';

const TABS: { id: ToolTab; label: string; system: string; reason: string }[] = [
  {
    id: 'history',
    label: 'Version History',
    system: 'Policy version store (no source connected)',
    reason: 'No policy version history is connected, so no versions, authors or diffs are available.',
  },
  {
    id: 'compare',
    label: 'Compare Policies',
    system: 'Policy comparison (no source connected)',
    reason: 'Comparison needs stored policy versions, which are not connected yet.',
  },
  {
    id: 'import-export',
    label: 'Import / Export',
    system: 'Policy import and export (no backend)',
    reason: 'No import or export service is connected, so nothing can be imported or downloaded from here.',
  },
];

export default function PolicyTools() {
  const [activeTab, setActiveTab] = useState<ToolTab>('history');
  const active = TABS.find(t => t.id === activeTab) ?? TABS[0];

  return (
    <div className="space-y-6">
      <div className="flex gap-1 p-1 bg-slate-100 rounded-lg w-fit">
        {TABS.map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`px-4 py-2 text-sm font-medium rounded-md transition-all ${
              activeTab === tab.id
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>
      <NotConfiguredPanel title={active.label} system={active.system} reason={active.reason} />
    </div>
  );
}
