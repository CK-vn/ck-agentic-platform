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

export default function GuardrailTargetSelect({ onChange, label = 'Guardrail' }: Props) {
  const [templates, setTemplates] = useState<GuardrailTemplate[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | undefined>(readParam);

  useEffect(() => {
    let live = true;
    guardrailsApi.list()
      .then((rows) => {
        if (!live) return;
        setTemplates(rows.filter((t) => t.guardrail_id && t.status !== 'deleted'));
      })
      .catch((e: Error) => live && setError(e.message || 'Request failed'));
    return () => { live = false; };
  }, []);

  useEffect(() => {
    if (!templates) return;
    const t = templates.find((x) => x.template_id === selected);
    onChange(t ? selected : undefined, t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [templates, selected]);

  const pick = (id: string) => {
    const next = id || undefined;
    setSelected(next);
    writeParam(next);
  };

  return (
    <div className="mb-4">
      <label htmlFor="guardrail-target" className="block text-sm font-medium text-slate-700 mb-1">{label}</label>
      {error ? (
        <p role="alert" className="text-sm text-red-700">Could not load guardrails: {error}. This is an error, not an empty list.</p>
      ) : (
        <select
          id="guardrail-target"
          className="w-full max-w-md rounded-lg border border-slate-300 px-3 py-2 text-sm"
          value={selected ?? ''}
          disabled={!templates}
          onChange={(e) => pick(e.target.value)}
        >
          <option value="">{templates ? 'Choose a tracked guardrail' : 'Loading guardrails'}</option>
          {(templates ?? []).map((t) => (
            <option key={t.template_id} value={t.template_id}>{t.name} ({t.guardrail_id})</option>
          ))}
        </select>
      )}
      {templates && templates.length === 0 && !error && (
        <p className="text-sm text-slate-600 mt-1">No guardrail is tracked yet. Create one or run discovery.</p>
      )}
    </div>
  );
}
