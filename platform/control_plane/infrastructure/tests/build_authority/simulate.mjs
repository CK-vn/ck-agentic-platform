// Decide IAM requests offline. stdin: {"policies": [doc], "boundaries": [doc]|null, "cases": [case]}.
// A case is {action, resource, context} or, to have the resource written from AWS's service
// reference, {action, names: {"*": name, "<ArnVariable>": value}, context}. One such case asks
// about every resource type the call needs. stdout: one {decision, resources} per case, where
// decision is Allowed only if every resource was, or the first refusal.
import { iamActionDetails, iamActionExists, iamResourceTypeDetails } from '@cloud-copilot/iam-data'
import { runSimulation, runUnsafeSimulation } from '@cloud-copilot/iam-simulate'

const ACCOUNT = '111122223333'
const REGION = 'us-east-1'
const principal = `arn:aws:iam::${ACCOUNT}:role/build`

async function resourcesFor(action, names) {
  const [service, name] = action.split(':')
  const details = await iamActionDetails(service, name)
  if (details.isWildcardOnly || details.resourceTypes.length === 0) return ['*']
  const usable = details.resourceTypes.filter(t => !/accesspoint|access-point/.test(t.name))
  const required = usable.filter(t => t.required)
  const arns = []
  for (const type of required.length ? required : usable.slice(0, 1)) {
    const { arn } = await iamResourceTypeDetails(service, type.name)
    const filled = arn
      .replace('${Partition}', 'aws').replace('${Region}', REGION).replace('${Account}', ACCOUNT)
      .replace(/\$\{(\w+)\}/g, (_, v) => names[v] ?? names['*'])
    arns.push(filled)
  }
  return arns
}

let text = ''
for await (const chunk of process.stdin) text += chunk
const { policies, boundaries, cases } = JSON.parse(text)
const named = docs => docs.map((policy, i) => ({ name: `p${i}`, policy }))
const out = []
// Keys and roles are also decided by their own policy. Theirs is the usual one here, which leaves the
// decision to the caller's policies: a refusal then comes from the build's policies and nothing else.
const trusting = action => ({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` }, Action: action, Resource: '*' }] })
const resourcePolicy = action => {
  if (action.startsWith('kms:')) return trusting('kms:*')
  if (action !== 'sts:AssumeRole') return undefined
  const { Resource, ...statement } = trusting('sts:AssumeRole').Statement[0]
  return { Version: '2012-10-17', Statement: [statement] }
}
for (const c of cases) {
  const [service, name] = c.action.split(':')
  if (!(await iamActionExists(service, name))) { out.push({ decision: 'UnknownAction' }); continue }
  const resources = c.resource ? [c.resource] : await resourcesFor(c.action, c.names)
  let decision = 'Allowed'
  for (const resource of resources) {
    const simulation = {
      request: { principal, action: c.action, resource: { resource, accountId: ACCOUNT }, contextVariables: c.context ?? {} },
      identityPolicies: named(policies), serviceControlPolicies: [], resourceControlPolicies: [],
      resourcePolicy: resource === '*' || resource.includes(':alias/') ? undefined : resourcePolicy(c.action),
      permissionBoundaryPolicies: boundaries ? named(boundaries) : undefined,
    }
    let got
    const r = await runSimulation(simulation, {})
    if (r.resultType !== 'error') got = r.overallResult
    // The reference writes some API Gateway and Lambda resource types so that no single one can be
    // picked. The evaluation is the same without that input check.
    else if (['no.resource.types', 'multiple.resource.types'].includes(r.errors?.message)) got = runUnsafeSimulation(simulation, {})
    else got = 'Error: ' + JSON.stringify(r.errors ?? r).slice(0, 300)
    if (got !== 'Allowed') { decision = got; break }
  }
  out.push({ decision, resources })
}
process.stdout.write(JSON.stringify(out))
