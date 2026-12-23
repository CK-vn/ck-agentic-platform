/**
 * GroundingThresholdTuner: choose grounding and relevance thresholds, then test them.
 *
 * The sliders are settings, not measurements. Testing sends your own cases (a source, a
 * question and a response) through Bedrock ApplyGuardrail with the right qualifiers, on a
 * saved guardrail version or on a temporary guardrail built from these thresholds. What
 * Bedrock returns is shown as returned; precision and recall appear only for a labeled
 * dataset with provenance. There is no tuning recommendation: a threshold is a policy choice.
 *
 * Below the runner, a corpus can also be stored as a durable run on a SAVED guardrail version
 * (Secure T09): it is queued, executed by a worker and read back from the server on refresh.
 */

import { useState } from 'react';
import GuardrailCaseRunner from './GuardrailCaseRunner';
import ValidationRunPanel from './ValidationRunPanel';

interface Props {
  initialGroundingThreshold?: number;
  initialRelevanceThreshold?: number;
  onThresholdsChange?: (grounding: number, relevance: number) => void;
  onClose?: () => void;
}

const PRESETS = [
  { name: 'Permissive', g: 0.5, r: 0.5 },
  { name: 'Balanced', g: 0.7, r: 0.7 },
  { name: 'Strict', g: 0.85, r: 0.85 },
  { name: 'Very Strict', g: 0.95, r: 0.9 },
];

export default function GroundingThresholdTuner({
  initialGroundingThreshold = 0.7,
  initialRelevanceThreshold = 0.7,
  onThresholdsChange,
  onClose,
}: Props) {
  const [groundingThreshold, setGroundingThreshold] = useState(initialGroundingThreshold);
  const [relevanceThreshold, setRelevanceThreshold] = useState(initialRelevanceThreshold);

  const handleGroundingChange = (value: number) => {
    setGroundingThreshold(value);
    onThresholdsChange?.(value, relevanceThreshold);
  };

  const handleRelevanceChange = (value: number) => {
    setRelevanceThreshold(value);
    onThresholdsChange?.(groundingThreshold, value);
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Grounding Threshold Tuner</h2>
          <p className="text-sm text-slate-500 mt-1">
            Choose the grounding and relevance thresholds to configure. These are settings, not measurements.
          </p>
        </div>
        {onClose && (
          <button onClick={onClose} className="p-2 hover:bg-slate-100 rounded-lg" aria-label="Close">
            <svg className="w-5 h-5 text-slate-500" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        )}
      </div>

      <div className="grid grid-cols-2 gap-6 p-5 bg-white rounded-xl border border-slate-200">
        <div>
          <div className="flex items-center justify-between mb-2">
            <label htmlFor="grounding-threshold" className="text-sm font-semibold text-slate-900">Grounding Threshold</label>
            <span className="text-lg font-bold text-blue-600" data-testid="grounding-value">{(groundingThreshold * 100).toFixed(0)}%</span>
          </div>
          <input
            id="grounding-threshold"
            type="range"
            min="0"
            max="100"
            value={groundingThreshold * 100}
            onChange={e => handleGroundingChange(Number(e.target.value) / 100)}
            className="w-full h-2 bg-slate-200 rounded-lg appearance-none cursor-pointer accent-blue-600"
          />
          <div className="flex justify-between text-[10px] text-slate-400 mt-1">
            <span>Permissive (0%)</span>
            <span>Strict (100%)</span>
          </div>
          <p className="text-xs text-slate-500 mt-2">
            Block responses where factual claims aren't supported by source documents
          </p>
        </div>

        <div>
          <div className="flex items-center justify-between mb-2">
            <label htmlFor="relevance-threshold" className="text-sm font-semibold text-slate-900">Relevance Threshold</label>
            <span className="text-lg font-bold text-violet-600" data-testid="relevance-value">{(relevanceThreshold * 100).toFixed(0)}%</span>
          </div>
          <input
            id="relevance-threshold"
            type="range"
            min="0"
            max="100"
            value={relevanceThreshold * 100}
            onChange={e => handleRelevanceChange(Number(e.target.value) / 100)}
            className="w-full h-2 bg-slate-200 rounded-lg appearance-none cursor-pointer accent-violet-600"
          />
          <div className="flex justify-between text-[10px] text-slate-400 mt-1">
            <span>Permissive (0%)</span>
            <span>Strict (100%)</span>
          </div>
          <p className="text-xs text-slate-500 mt-2">
            Block responses that don't directly address the user's question
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <span className="text-xs text-slate-500">Presets:</span>
        {PRESETS.map(preset => (
          <button
            key={preset.name}
            onClick={() => {
              setGroundingThreshold(preset.g);
              setRelevanceThreshold(preset.r);
              onThresholdsChange?.(preset.g, preset.r);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
              groundingThreshold === preset.g && relevanceThreshold === preset.r
                ? 'bg-blue-600 text-white'
                : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
            }`}
          >
            {preset.name}
          </button>
        ))}
      </div>

      <GuardrailCaseRunner
        kind="grounding"
        draftHint="Contextual grounding needs thresholds to test."
        draft={() => ({
          name: 'grounding-draft',
          contextual_grounding: { enabled: true, grounding_threshold: groundingThreshold, relevance_threshold: relevanceThreshold },
        })}
      />

      <ValidationRunPanel caseKind="grounding" title="Stored grounding runs on a saved version" />
    </div>
  );
}
