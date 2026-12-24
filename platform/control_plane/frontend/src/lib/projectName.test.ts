import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { projectNameFor } from './projectName';

const source = (path: string) => readFileSync(join(__dirname, '..', path), 'utf8');

describe('the project_name a deploy form sends', () => {
  it('is the deployment name, sanitised, when the template declares no fixed value', () => {
    expect(projectNameFor('My App_2')).toBe('my-app-2');
    expect(projectNameFor('x', [{ name: 'project_name' }])).toBe('x');
    expect(projectNameFor('x', [{ name: 'aws_region', enum: ['us-east-1'] }])).toBe('x');
  });

  it('is the fixed value when the template cannot take another name', () => {
    expect(projectNameFor('team-a', [{ name: 'project_name', enum: ['market-surveillance'] }])).toBe('market-surveillance');
  });

  it('is what both deploy forms send', () => {
    expect(source('components/DeploymentCreate.tsx')).toContain('projectNameFor(e.target.value, selectedTemplate.parameters)');
    expect(source('components/RefImplDeployCreate.tsx')).toContain('project_name: projectNameFor(deployName, impl.parameters)');
  });

  it('is declared by the market-surveillance page exactly as the catalog template declares it', () => {
    const template = JSON.parse(readFileSync(join(
      __dirname, '../../../../../applications/reference_implementations/market-surveillance/template.json'), 'utf8'));
    const declared = template.parameters.find((p: { name: string }) => p.name === 'project_name');
    expect(declared.enum).toEqual(['market-surveillance']);
    const page = source('components/ReferenceImplementations.tsx');
    const block = page.slice(page.indexOf("id: 'market-surveillance'"), page.indexOf("id: 'shopping-concierge-agent'"));
    expect(block).toContain("enum: ['market-surveillance']");
  });
});
