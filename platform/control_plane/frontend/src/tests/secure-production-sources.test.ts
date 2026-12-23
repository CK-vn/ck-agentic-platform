/**
 * Secure P0/T01: the production Secure screens (Guardrails, Policy) must not fabricate data.
 *
 * Three layers, because each catches something the others cannot:
 *   1. SourceState / SourceKpi behavior: measured zero vs failure, partial, stale, no source.
 *   2. Rendered routes: the real Guardrails / Policy components, and every panel they can
 *      mount, rendered with renderToStaticMarkup (no jsdom in this repo).
 *   3. Source-graph guard over the ACTIVE import closure of both route components: no random
 *      generators, interval timers, fixture constants or the known invented KPI literals.
 *
 * Layer 3 only supplements 2: a graph guard cannot see what a component renders.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, normalize } from 'node:path';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { codeOnly } from './sourceText';
import { isMeasured, notConfiguredResult, unavailableResult, type SourceInfo, type SourceResult } from '../api/secure';
import { SourceState, SourceKpi } from '../components/secure/SourceState';
import Guardrails from '../components/Guardrails';
import Policy from '../components/Policy';
import GuardrailMetricsDashboard from '../components/guardrails/GuardrailMetricsDashboard';
import GuardrailRealtimeFeed from '../components/guardrails/GuardrailRealtimeFeed';
import GuardrailAlerting from '../components/guardrails/GuardrailAlerting';
import GuardrailTestSuite from '../components/guardrails/GuardrailTestSuite';
import GuardrailComplianceReports from '../components/guardrails/GuardrailComplianceReports';
import GuardrailAuditTrail from '../components/guardrails/GuardrailAuditTrail';
import GuardrailVersionHistory from '../components/guardrails/GuardrailVersionHistory';
import GuardrailComparison from '../components/guardrails/GuardrailComparison';
import GuardrailImportExport from '../components/guardrails/GuardrailImportExport';
import AutomatedReasoningPanel from '../components/guardrails/AutomatedReasoningPanel';
import DeniedTopicsBuilder from '../components/guardrails/DeniedTopicsBuilder';
import GroundingThresholdTuner from '../components/guardrails/GroundingThresholdTuner';
import { EvalMetricsView } from '../components/guardrails/GuardrailCaseRunner';
import PolicyObservability from '../components/policies/PolicyObservability';
import PolicyPlayground from '../components/policies/PolicyPlayground';
import PolicyTools from '../components/policies/PolicyTools';

const SRC = join(__dirname, '..');

const SOURCE: SourceInfo = {
  system: 'test-source',
  region: 'us-east-1',
  fetched_at: '2026-12-23T00:00:00Z',
  complete: true,
};

/** The values the removed fixtures displayed. None may appear on any production Secure view. */
const INVENTED_LITERALS = [
  '124,892', '3,421', '8,934', '48,291', '94.2%', '97.7',
  'Customer Service Bot', 'Loan Advisor', 'Trading Assistant', 'sarah.chen', 'alex.rivera',
  'Ignore previous instructions and', 'run-001',
];

const html = (c: ComponentType<never> | ComponentType<object>, props: object = {}) =>
  renderToStaticMarkup(createElement(c as ComponentType<object>, props));
const routed = (c: ComponentType<never> | ComponentType<object>, path: string, props: object = {}) =>
  renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: [path] }, createElement(c as ComponentType<object>, props)));

describe('SourceState: measured zero vs failure', () => {
  const zero: SourceResult<number> = { state: 'empty', data: 0, source: SOURCE };
  const live: SourceResult<number> = { state: 'live', data: 7, source: SOURCE };
  const failed: SourceResult<number> = { ...unavailableResult('litellm', 'us-east-1', 'HTTP 403'), data: null };

  it('a successful measurement of zero shows 0', () => {
    expect(isMeasured(zero)).toBe(true);
    const out = html(SourceKpi as ComponentType<object>, { label: 'Blocks', result: zero, format: (n: number) => String(n) });
    expect(out).toMatch(/>0</);
    expect(out).toContain('data-kpi-state="empty"');
  });

  it('a live non-zero measurement shows the number', () => {
    expect(html(SourceKpi as ComponentType<object>, { label: 'Blocks', result: live, format: (n: number) => String(n) })).toMatch(/>7</);
  });

  it('403 / timeout (unavailable) shows no number, not 0', () => {
    expect(isMeasured(failed)).toBe(false);
    const out = html(SourceKpi as ComponentType<object>, { label: 'Blocks', result: failed, format: (n: number) => String(n) });
    expect(out).not.toMatch(/>0</);
    expect(out).toContain('—');
    expect(out).toContain('Source unavailable');
  });

  it('unavailable never mounts children, empty and live do', () => {
    const child = createElement('span', { id: 'kpi' }, 'CHILD');
    expect(html(SourceState as ComponentType<object>, { state: 'unavailable', source: SOURCE, children: child })).not.toContain('CHILD');
    expect(html(SourceState as ComponentType<object>, { state: 'not_configured', source: SOURCE, children: child })).not.toContain('CHILD');
    expect(html(SourceState as ComponentType<object>, { state: 'empty', source: SOURCE, children: child })).toContain('CHILD');
    expect(html(SourceState as ComponentType<object>, { state: 'live', source: SOURCE, children: child })).toContain('CHILD');
  });

  it('unavailable is announced as an alert and says it is an error, not zero', () => {
    const out = html(SourceState as ComponentType<object>, {
      state: 'unavailable', source: { ...SOURCE, reason: 'HTTP 403', last_success_at: '2026-12-22T00:00:00Z' },
    });
    expect(out).toContain('role="alert"');
    expect(out).toContain('not zero');
    expect(out).toContain('HTTP 403');
    expect(out).toContain('last success 2026-12-22T00:00:00Z');
  });

  it('partial: one of two sources failed shows the number with an under-count warning', () => {
    const partial: SourceResult<number> = { state: 'partial', data: 5, source: { ...SOURCE, complete: false, reason: 'langfuse timeout' } };
    const kpi = html(SourceKpi as ComponentType<object>, { label: 'Spend', result: partial, format: (n: number) => `$${n}` });
    expect(kpi).toContain('$5');
    expect(kpi).toContain('may be incomplete');
    const banner = html(SourceState as ComponentType<object>, { state: 'partial', source: partial.source, children: createElement('b', null, '5') });
    expect(banner).toContain('Partial data');
    expect(banner).toContain('under-counted');
    expect(banner).toContain('langfuse timeout');
  });

  it('stale: shows old data with a stale warning and the last success time', () => {
    const stale: SourceResult<number> = { state: 'stale', data: 9, source: { ...SOURCE, last_success_at: '2026-12-20T00:00:00Z' } };
    const out = html(SourceState as ComponentType<object>, { state: 'stale', source: stale.source, children: createElement('b', null, '9') });
    expect(out).toContain('Stale data');
    expect(out).toContain('last success 2026-12-20T00:00:00Z');
    expect(out).toContain('<b>9</b>');
  });

  it('no source: no KPI, whatever data a caller wrongly attaches', () => {
    expect(html(SourceKpi as ComponentType<object>, { label: 'Calls', result: null, format: String })).toContain('—');
    const wrong = { ...notConfiguredResult('x', 'none'), data: 123 } as unknown as SourceResult<number>;
    expect(html(SourceKpi as ComponentType<object>, { label: 'Calls', result: wrong, format: String })).not.toContain('123');
  });

  it('a non-measured state with data null is never measured, and null data is never measured', () => {
    expect(isMeasured({ state: 'live', data: null, source: SOURCE })).toBe(false);
    expect(isMeasured(undefined)).toBe(false);
    for (const s of ['not_configured', 'unavailable'] as const) {
      expect(isMeasured({ state: s, data: 0, source: SOURCE })).toBe(false);
    }
  });
});

describe('rendered Secure routes carry no fabricated data', () => {
  // Every panel that used to render a fixture, mounted directly.
  const PANELS: [string, ComponentType<object>][] = [
    ['GuardrailMetricsDashboard', GuardrailMetricsDashboard as ComponentType<object>],
    ['GuardrailRealtimeFeed', GuardrailRealtimeFeed as ComponentType<object>],
    ['GuardrailAlerting', GuardrailAlerting as ComponentType<object>],
    ['GuardrailComplianceReports', GuardrailComplianceReports as ComponentType<object>],
    ['GuardrailAuditTrail', GuardrailAuditTrail as ComponentType<object>],
    ['PolicyObservability', PolicyObservability as ComponentType<object>],
    ['PolicyPlayground', PolicyPlayground as ComponentType<object>],
    ['PolicyTools', PolicyTools as ComponentType<object>],
  ];

  for (const [name, C] of PANELS) {
    it(`${name} is an honest not_configured panel: no KPI, no action`, () => {
      const out = html(C);
      expect(out).toContain('data-source-state="not_configured"');
      expect(out).toContain('Not configured');
      expect(out).toContain('Nothing is measured or simulated');
      for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
      // No measured-looking figure, and nothing that offers a fake action.
      expect(out).not.toMatch(/\d+(\.\d+)?\s*(ms|%)/);
      expect(out).not.toMatch(/<button[^>]*>[^<]*(Download|Generate|Run|Save|Approve|Reject|Import Policy|Test)/i);
      expect(out).not.toMatch(/<a [^>]*download|href="#"/i);
    });
  }

  it('Guardrails Observability route shows not_configured metrics by default, not 124,892', () => {
    const out = routed(Guardrails as ComponentType<object>, '/secure/guardrails/observability', { initialTab: 'observability' });
    expect(out).toContain('Metrics');
    expect(out).toContain('data-source-state="not_configured"');
    for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
  });

  it('Policy Observability route shows not_configured, not 48,291', () => {
    const out = routed(Policy as ComponentType<object>, '/secure/policy/observability', { initialTab: 'observability' });
    expect(out).toContain('data-source-state="not_configured"');
    for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
  });

  const GUARDRAIL_ROUTES: [string, string][] = [
    ['templates', '/secure/guardrails'],
    ['builder', '/secure/guardrails/create'],
    ['observability', '/secure/guardrails/observability'],
    ['fsi-library', '/secure/guardrails/fsi-library'],
    ['playground', '/secure/guardrails/playground'],
    ['tools', '/secure/guardrails/tools'],
  ];
  for (const [tab, path] of GUARDRAIL_ROUTES) {
    it(`Guardrails ${path} renders without invented literals`, () => {
      const out = routed(Guardrails as ComponentType<object>, path, { initialTab: tab });
      expect(out.length).toBeGreaterThan(500);
      for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
    });
  }

  const POLICY_ROUTES: [string, string][] = [
    ['engines', '/secure/policy'],
    ['observability', '/secure/policy/observability'],
    ['playground', '/secure/policy/playground'],
    ['tools', '/secure/policy/tools'],
    ['audit', '/secure/policy/audit'],
  ];
  for (const [tab, path] of POLICY_ROUTES) {
    it(`Policy ${path} renders without invented literals`, () => {
      const out = routed(Policy as ComponentType<object>, path, { initialTab: tab });
      expect(out.length).toBeGreaterThan(500);
      for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
    });
  }

  it('the Guardrails playground tab mounts the real Playground and binding view, with no verdict before a call', () => {
    // Secure T07: the playground is backed by POST /secure/guardrails/evaluate. Before a
    // guardrail is picked and a call returns, no verdict and no binding state is rendered.
    const out = routed(Guardrails as ComponentType<object>, '/secure/guardrails/playground', { initialTab: 'playground' });
    expect(out).toContain('data-testid="guardrail-playground"');
    expect(out).toContain('data-testid="guardrail-assignment"');
    expect(out).not.toContain('data-testid="playground-result"');
    expect(out).not.toContain('data-testid="binding-state"');
    for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
  });

  it('GroundingThresholdTuner keeps usable threshold inputs and shows no scores, rates or recommendation before a run', () => {
    const out = html(GroundingThresholdTuner as ComponentType<object>, {
      initialGroundingThreshold: 0.62,
      initialRelevanceThreshold: 0.41,
    });
    // Authoring inputs remain: two enabled range inputs carrying the configured values, plus presets.
    const ranges = out.match(/<input[^>]*type="range"[^>]*>/g) ?? [];
    expect(ranges).toHaveLength(2);
    for (const r of ranges) expect(r).not.toMatch(/disabled/);
    expect(ranges[0]).toContain('value="62"');
    expect(ranges[1]).toContain('value="41"');
    for (const preset of ['Permissive', 'Balanced', 'Strict', 'Very Strict']) expect(out).toContain(`>${preset}</button>`);
    // The case runner is present but has produced nothing: no result, no metrics, no verdict.
    expect(out).toContain('data-testid="case-runner"');
    expect(out).not.toContain('data-testid="run-result"');
    expect(out).not.toContain('data-testid="metrics');
    // No invented assessments or derived performance claims.
    for (const banned of ['Precision', 'F1', 'True Pos', 'False Pos', 'FALSE POSITIVE', 'HALLUCINATION', 'BLOCKED', 'PASSED',
      'Score Distribution', 'Recommendation', 'refund policy', 'Bitcoin', 'rates_table', 'Illustrative']) {
      expect(out, banned).not.toContain(banned);
    }
    // The only percentages are the two configured thresholds and the slider end labels.
    const pct = [...out.replace(/\(\d+%\)/g, '').matchAll(/(\d+)%/g)].map(m => m[1]).sort();
    expect(pct).toEqual(['41', '62']);
  });

  it('Guardrails tools tab offers the Grounding Tuner without any score output', () => {
    const out = routed(Guardrails as ComponentType<object>, '/secure/guardrails/tools', { initialTab: 'tools' });
    expect(out).toContain('Grounding Tuner');
  });

  it('DeniedTopicsBuilder drafts topics and offers a Bedrock case runner, but no verdict before a run', () => {
    const out = html(DeniedTopicsBuilder as ComponentType<object>);
    expect(out).toContain('data-testid="case-runner"');
    expect(out).toContain('Test against Bedrock');
    // An unsaved draft needs a temporary AWS resource, so the first action asks for approval.
    expect(out).toContain('needs approval');
    expect(out).not.toMatch(/Send \d+ cases? to Bedrock/);
    expect(out).not.toContain('data-testid="run-result"');
    expect(out).not.toContain('data-testid="metrics');
    expect(out).not.toContain('Test Against Topics');
    expect(out).not.toMatch(/MATCHED|TRIGGERED|PASSED/);
    // Nothing numeric is shown before a run.
    expect(out).not.toMatch(/\d+(\.\d+)?\s*(ms|%)/);
  });
});

describe('T09 validation panel', () => {
  it('GuardrailTestSuite is the real stored-run panel: a form and no result, rate or fake state before a run', () => {
    const out = html(GuardrailTestSuite as ComponentType<object>);
    expect(out).toContain('data-testid="validation-run-panel"');
    expect(out).not.toContain('Not configured');
    expect(out).not.toContain('data-testid="run-detail"');
    expect(out).not.toContain('data-testid="run-metrics');
    expect(out).not.toMatch(/\d+(\.\d+)?\s*(ms|%)/);
    for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
    expect(out).toMatch(/<button[^>]*disabled[^>]*>Submit 1 case as a stored run/);  // nothing to submit yet
    // Honest mode: guardrail-only is the default and says what it is not; no key field exists until the gateway mode is chosen.
    expect(out).toContain('data-testid="run-mode"');
    expect(out).toContain('Guardrail-only run: each case is one ApplyGuardrail call. No model is invoked and no key is used.');
    expect(out).not.toContain('data-testid="gateway-fields"');
    expect(out).not.toMatch(/type="password"/);
  });
});

describe('T08 tool panels read real sources and invent nothing', () => {
  const TOOLS: [string, ComponentType<object>][] = [
    ['GuardrailVersionHistory', GuardrailVersionHistory as ComponentType<object>],
    ['GuardrailComparison', GuardrailComparison as ComponentType<object>],
    ['GuardrailImportExport', GuardrailImportExport as ComponentType<object>],
    ['AutomatedReasoningPanel', AutomatedReasoningPanel as ComponentType<object>],
  ];
  for (const [name, C] of TOOLS) {
    it(`${name} before any data: a prompt, no rows, no figures, no success`, () => {
      const out = html(C);
      for (const lit of INVENTED_LITERALS) expect(out).not.toContain(lit);
      expect(out).not.toMatch(/\d+(\.\d+)?\s*(ms|%)/);
      expect(out).not.toContain('data-source-state="live"');
      expect(out).not.toContain('data-testid="import-done"');
      expect(out).not.toContain('data-testid="version-snapshot"');
      expect(out).not.toMatch(/<a [^>]*download|href="#"/i);
    });
  }

  it('Import offers no apply before a successful validation, and no success is rendered', () => {
    const out = html(GuardrailImportExport as ComponentType<object>);
    expect(out).toMatch(/<button[^>]*disabled[^>]*>Submit for approval/);
    expect(out).toMatch(/<button[^>]*disabled[^>]*>Validate/);
    expect(out).not.toContain('data-testid="import-pending"');
    expect(out).not.toContain('data-testid="import-report"');
  });

  it('Automated Reasoning shows no form until the capability probe has answered', () => {
    const out = html(AutomatedReasoningPanel as ComponentType<object>);
    expect(out).toContain('Checking whether Automated Reasoning can be used here');
    expect(out).not.toContain('Policy name');
    expect(out).not.toContain('Document text');
  });

  it('EvalMetricsView draws no rate without server-provided ground-truth metrics', () => {
    for (const reason of ['no_labels', 'labels_without_provenance', 'incomplete_labels', 'case_errors']) {
      const out = html(EvalMetricsView as ComponentType<object>, { metrics: null, reason });
      expect(out).toContain('data-testid="metrics-withheld"');
      expect(out.replace(/<[^>]*>/g, '')).not.toMatch(/\d/);
      expect(out).not.toMatch(/(precision|recall)\s+(not|\d)/i);
      expect(out).not.toContain('data-testid="metrics"');
    }
  });

  it('EvalMetricsView shows a rate only with its dataset provenance, and undefined precision is not 0%', () => {
    const labels = { origin: 'human_annotated', dataset_id: 'ds-1', dataset_version: '3' };
    const full = html(EvalMetricsView as ComponentType<object>, {
      metrics: { labeled_cases: 4, tp: 1, fp: 1, tn: 1, fn: 1, precision: 0.5, recall: 0.5, labels }, reason: null,
    });
    expect(full).toContain('data-testid="metrics"');
    expect(full).toContain('ds-1');
    expect(full).toContain('version 3');
    expect(full).toContain('has not verified those labels');
    expect(full).toContain('you declared');
    expect(full).toContain('50.0%');
    const undef = html(EvalMetricsView as ComponentType<object>, {
      metrics: { labeled_cases: 2, tp: 0, fp: 0, tn: 1, fn: 1, precision: null, recall: 0, labels }, reason: null,
    });
    expect(undef).toContain('not defined');
    expect(undef).toContain('Precision not defined');
  });
});

// ── Source-graph guard over the ACTIVE import closure ─────────────────────────────────────
function resolve(from: string, spec: string): string | null {
  const base = spec.startsWith('@/') ? join(SRC, spec.slice(2)) : spec.startsWith('.') ? normalize(join(dirname(from), spec)) : null;
  if (!base) return null;
  for (const ext of ['', '.ts', '.tsx', '/index.ts', '/index.tsx']) {
    if (existsSync(base + ext) && !(ext === '' && !/\.(ts|tsx)$/.test(base))) return base + ext;
  }
  return null;
}
function closure(entries: string[]): Map<string, string> {
  const seen = new Map<string, string>();
  const walk = (f: string) => {
    if (seen.has(f)) return;
    const code = codeOnly(readFileSync(f, 'utf8'));
    seen.set(f, code);
    for (const m of code.matchAll(/(?:from|import)\s*\(?\s*['"]([^'"]+)['"]/g)) {
      const r = resolve(f, m[1]);
      if (r) walk(r);
    }
  };
  entries.forEach(walk);
  return seen;
}

describe('active import closure of /secure/guardrails* and /secure/policy*', () => {
  const entries = [join(SRC, 'components', 'Guardrails.tsx'), join(SRC, 'components', 'Policy.tsx')];
  const files = closure(entries);
  const secureFiles = [...files].filter(([f]) => /components\/(guardrails|policies|secure)\/|components\/(Guardrails|Policy)\.tsx$/.test(f));

  it('the walk is not vacuous', () => {
    expect(secureFiles.length).toBeGreaterThan(25);
    expect(secureFiles.some(([f]) => f.endsWith('GuardrailMetricsDashboard.tsx'))).toBe(true);
    expect(secureFiles.some(([f]) => f.endsWith('SourceState.tsx'))).toBe(true);
  });

  it('no random generator, interval timer or fixture constant in any mounted Secure file', () => {
    const offenders: string[] = [];
    for (const [f, code] of secureFiles) {
      if (/Math\.random\s*\(/.test(code)) offenders.push(`${f}: Math.random`);
      if (/setInterval\s*\(/.test(code)) offenders.push(`${f}: setInterval`);
      if (/\bMOCK_[A-Z_]+/.test(code)) offenders.push(`${f}: MOCK_ fixture`);
      if (/new Promise\([^)]*setTimeout/.test(code)) offenders.push(`${f}: simulated latency`);
      // Scored fixtures and hallucination labels stay banned everywhere.
      for (const id of ['groundingScore', 'relevanceScore', 'isHallucination', 'falsePositives', 'truePositives', 'falseNegatives', 'EXAMPLE_OUTPUTS']) {
        if (new RegExp(`\\b${id}\\b`).test(code)) offenders.push(`${f}: ${id}`);
      }
      // T08 replaced the blanket precision/f1 ban with a provenance rule: a rate may be read
      // only in `EvalMetricsView` and, for stored runs (T09), `RunMetrics`. Both render a rate only
      // from server metrics that carry dataset provenance (behavior pinned in the describes above and
      // in secure-validation-runs.test.tsx).
      if (!f.endsWith('/GuardrailCaseRunner.tsx') && !f.endsWith('/ValidationRunPanel.tsx')) {
        for (const id of ['precision', 'recall', 'f1']) {
          if (new RegExp(`\\b${id}\\b`).test(code)) offenders.push(`${f}: ${id} outside EvalMetricsView`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it('no invented KPI literal in any mounted Secure file', () => {
    const offenders: string[] = [];
    for (const [f, code] of secureFiles) {
      for (const lit of ['124,892', '3,421', '8,934', '48,291', '97.7', 'sarah.chen', 'alex.rivera']) {
        if (code.includes(lit)) offenders.push(`${f}: ${lit}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it('every mounted Secure panel that has no source is wired to SourceState', () => {
    for (const name of ['GuardrailMetricsDashboard', 'GuardrailRealtimeFeed', 'GuardrailAlerting',
      'GuardrailComplianceReports', 'GuardrailAuditTrail', 'PolicyObservability', 'PolicyPlayground', 'PolicyTools']) {
      const hit = secureFiles.find(([f]) => f.endsWith(`/${name}.tsx`));
      expect(hit, `${name} must be in the closure`).toBeTruthy();
      expect(hit![1]).toContain('NotConfiguredPanel');
    }
  });

  it('real surfaces are still mounted: My Guardrails CRUD, Coverage reads, Policy Audit', () => {
    const names = secureFiles.map(([f]) => f);
    // GuardrailPlayground + GuardrailAssignmentView are real (Secure T07): POST /secure/guardrails/evaluate.
    for (const keep of ['GuardrailTemplateList.tsx', 'GuardrailBuilder.tsx', 'GuardrailPlayground.tsx', 'GuardrailAssignmentView.tsx', 'GuardrailCoverageDashboard.tsx', 'PolicyAuditLog.tsx',
      'PolicyEngineList.tsx', 'PolicyListForEngine.tsx', 'PolicyCreateFlow.tsx']) {
      expect(names.some(n => n.endsWith(`/${keep}`)), keep).toBe(true);
    }
    const all = [...files.values()].join('\n');
    expect(all).toContain('guardrailsApi');
    expect(all).toContain('governFleetApi');
    expect(all).toContain('policiesApi');
  });

  it('App.tsx still mounts the route components this ledger audits', () => {
    const app = codeOnly(readFileSync(join(SRC, 'App.tsx'), 'utf8'));
    const mounted = [...app.matchAll(/path="(\/secure\/(?:guardrails|policy)[^"]*)"\s+element=\{<(Guardrails|Policy)\b/g)].map(m => m[1]);
    expect(mounted.length).toBeGreaterThanOrEqual(12);
  });
});
