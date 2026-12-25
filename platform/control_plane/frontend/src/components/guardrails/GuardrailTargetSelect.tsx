/**
 * GuardrailTargetSelect: choose which tracked guardrail a tool reads or writes.
 *
 * The choice lives in the URL (`?guardrail=<template id>`), so a browser refresh keeps it
 * and the panel re-reads the real data. Nothing is cached here: the list is a live
 * `GET /guardrails`, and a failed read says so instead of showing an empty list.
 */
import { useEffect, useState } from 'react';
import { guardrailsApi } from '../../api/client';
import type { GuardrailTemplate } from '../../types';
import { optionLabel, resolveSelection, type Selection } from './guardrailIdentity';

const PARAM = 'guardrail';

function readParam(): string | undefined {
  if (typeof window === 'undefined') return undefined;
  return new URLSearchParams(window.location.search).get(PARAM) ?? undefined;
}

function writeParam(id: string | undefined) {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  if (id) url.searchParams.set(PARAM, id);
  else url.searchParams.delete(PARAM);
  window.history.replaceState(window.history.state, '', url);
}

interface Props {
  /** Called with the selected template id and its row (undefined when cleared). */
  onChange: (templateId: string | undefined, template?: GuardrailTemplate) => void;
  label?: string;
}

export function SelectionNote({ selection, onUse }: { selection: Selection<GuardrailTemplate>; onUse: (templateId: string) => void }) {
  switch (selection.kind) {
    case 'template':
      return (
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 text-xs text-slate-600" data-testid="guardrail-identity">
          <dt>Template ID (this platform)</dt><dd className="font-mono">{selection.template.template_id}</dd>
          <dt>Bedrock guardrail ID (AWS)</dt><dd className="font-mono">{selection.template.guardrail_id}</dd>
        </dl>
      );
    case 'bedrock_id':
      return (
        <p role="alert" data-testid="selection-bedrock-id" className="mt-2 text-sm text-amber-900">
          The link has the Bedrock guardrail ID <span className="font-mono">{selection.template.guardrail_id}</span>, not a template ID. That guardrail
          belongs to the template {selection.template.name}.{' '}
          <button type="button" className="underline" onClick={() => onUse(selection.template.template_id)}>Use this template</button>
        </p>
      );
    case 'not_created':
      return <p role="alert" className="mt-2 text-sm text-amber-900">The template {selection.template.name} has not been created in Bedrock yet, so it has no versions.</p>;
    case 'unknown':
      return <p role="alert" data-testid="selection-unknown" className="mt-2 text-sm text-red-700">No template here has the ID <span className="font-mono">{selection.given}</span>. Choose one from the list.</p>;
    default:
      return null;
  }
}

export default function GuardrailTargetSelect({ onChange, label = 'Guardrail' }: Props) {
  const [templates, setTemplates] = useState<GuardrailTemplate[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | undefined>(readParam);

  useEffect(() => {
    let live = true;
    guardrailsApi.list()
      .then((rows) => {
        if (!live) return;
        setTemplates(rows.filter((t) => t.status !== 'deleted'));
      })
      .catch((e: Error) => live && setError(e.message || 'Request failed'));
    return () => { live = false; };
  }, []);

  useEffect(() => {
    if (!templates) return;
    const s = resolveSelection(templates, selected);
    if (s.kind === 'template') onChange(s.template.template_id, s.template);
    else onChange(undefined, undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [templates, selected]);

  const pick = (id: string) => {
    const next = id || undefined;
    setSelected(next);
    writeParam(next);
  };

  const selection = resolveSelection(templates ?? [], selected);
  const usable = (templates ?? []).filter((t) => t.guardrail_id);

  return (
    <div className="mb-4">
      <label htmlFor="guardrail-target" className="block text-sm font-medium text-slate-700 mb-1">{label}</label>
      {error ? (
        <p role="alert" className="text-sm text-red-700">Could not load guardrails: {error}. This is an error, not an empty list.</p>
      ) : (
        <select
          id="guardrail-target"
          className="w-full max-w-md rounded-lg border border-slate-300 px-3 py-2 text-sm"
          value={selection.kind === 'template' ? selected : ''}
          disabled={!templates}
          onChange={(e) => pick(e.target.value)}
        >
          <option value="">{templates ? 'Choose a tracked guardrail' : 'Loading guardrails'}</option>
          {usable.map((t) => (
            <option key={t.template_id} value={t.template_id}>{optionLabel(t)}</option>
          ))}
        </select>
      )}
      {templates && <SelectionNote selection={selection} onUse={pick} />}
      {templates && usable.length === 0 && !error && (
        <p className="text-sm text-slate-600 mt-1">No guardrail is tracked yet. Create one or run discovery.</p>
      )}
    </div>
  );
}
