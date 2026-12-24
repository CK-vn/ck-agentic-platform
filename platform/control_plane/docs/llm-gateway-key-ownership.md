# LLM gateway: routing and virtual keys of Foundry deployments

## Routing

A Foundry deploy uses the LLM gateway, or calls Bedrock directly only when there is no gateway.

| Gateway records (`llm-gateway` deployments) | Foundry deploy |
|---|---|
| none, or all `destroyed` | direct Bedrock, stated in the request as `model_access: direct-bedrock` |
| exactly one, `deployed`, with endpoint and master key reference | that gateway, `model_access: llm-gateway` |
| pending, failed, destroying or any other state | refused: `llm_gateway_not_ready` (HTTP 503, `retryable`) |
| deployed without its outputs | refused, same error |
| more than one that is not `destroyed` | refused, same error |

The check runs at the request, before the claim and again after it. Before the claim, a gateway that
is not ready does not use up the approval: run it again when the same gateway is ready. After the
claim it does, and a new request is needed. A gateway that appears, changes or disappears after the
request always needs a new approval.

A request cannot set `LLM_GATEWAY_BASE_URL` or `LLM_GATEWAY_API_KEY_SECRET_ARN`.

A gateway stuck in a state that can be neither redeployed nor destroyed blocks Foundry deploys until
an operator repairs its record. That is intended: the platform cannot tell whether it is running.

A gateway without a deployment record (one wired only through environment variables) is not seen by
this check.

## One key, one deployment

Each deployment gets its own key. The secret is named
`llm-gateway-foundry-<use case>-<framework>-<hash>`. The hash covers the use case, framework, full
deployment id and gateway deployment id. These tags must all match before the platform reuses,
revokes or deletes a key:

`managed_by`, `purpose` (`foundry-virtual-key`), `use_case`, `framework`, `deployment_id`,
`gateway_deployment_id`, `gateway_endpoint`

Nothing is revoked when a destroy starts. The state machine marks the record `destroyed` only after
the teardown build succeeds, and the next read of the deployment (`GET /deployments/{id}` or
`/status`) then revokes its key. A failed or unfinished teardown keeps the key.

The key is sent only to the gateway that issued it. The secret is deleted only after that gateway
accepts the revocation, or when that gateway is `destroyed`. Otherwise the secret is kept and the
deployment's history says, once, that the key was not revoked.

There is one attempt per deployment: a conditional claim on the record
(`gateway_key_claimed_at`, `gateway_key_outcome`) stops repeated and concurrent reads. A claim
older than five minutes with no outcome belongs to a request that died and is taken over. A recorded
`kept` outcome is not retried; an operator revokes that key.

Until somebody reads a destroyed deployment its key stays valid. A record the platform will not
destroy (see secure-teardown-runbook.md) never becomes `destroyed`: revoke its key by hand after the
manual teardown.

## Keys from earlier releases

Earlier names used only the first 8 characters of an id that starts with the use case, so all
deployments of a use case and framework shared one key. The platform cannot tell who still uses such
a key. It therefore never reuses, overwrites, revokes or deletes one.

- Running deployments keep working on the shared key.
- A new deployment gets its own key.
- Destroying an old deployment leaves the shared key and writes a note in its history.

To retire a shared key, an operator:

1. Lists secrets named `llm-gateway-foundry-*` that have no `purpose` tag.
2. Finds every deployment that is not `destroyed` and has that secret in
   `LLM_GATEWAY_API_KEY_SECRET_ARN`.
3. Moves each of those deployments off the key. A second deployment of the same use case and
   framework writes the same Terraform state, so it is refused while the first is live
   (`state_in_use`), and destroying "the old one" would remove the new resources. Either:
   - destroy the deployment through the platform, then deploy it again (new key). Its data goes
     with it: copy out what must be kept first, and expect an outage; or
   - deploy the replacement under a different use case or framework, move the callers, then
     destroy the old deployment, which has a state of its own.

   When several live records already share one state, the platform destroys none of them; see
   secure-teardown-runbook.md, section 4.
4. When none is left, revokes the key in the gateway's admin UI and deletes the secret.

No migration script is shipped and none has been run.
