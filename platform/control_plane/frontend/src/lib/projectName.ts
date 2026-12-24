/**
 * The `project_name` a deploy form sends: the template's fixed value when it declares one
 * (its resource names and Terraform state cannot take another, and the API refuses one),
 * otherwise the deployment name.
 */
export function projectNameFor(deploymentName: string, declared: { name: string; enum?: unknown[] }[] = []): string {
  const fixed = declared.find((p) => p.name === 'project_name')?.enum;
  return fixed?.length === 1 ? String(fixed[0]) : deploymentName.toLowerCase().replace(/[^a-z0-9-]/g, '-');
}
