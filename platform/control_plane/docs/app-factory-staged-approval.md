# App Factory: why deployment is off, and how to restore it

**Status:** deployment is off since the R1-R4 review (finding F1). Creating and browsing
submissions works.

## Why

The old flow was one step: approve a submission, then a build asked a model to write the code,
applied it with the shared build role and deployed it. The approver could only see the submission
text. The code did not exist yet, the build read the submission again from DynamoDB, the build
role can change most of the account, and the shipped policy approves `application:deploy`
automatically. The flow also ignored the LLM gateway.

## What refuses

`backend/src/secure/app_factory_gate.py` is a constant, not a setting. The error code is
`app_factory_deploy_disabled` (HTTP 409).

| Way in | What happens |
|---|---|
| `POST /app-factory/submissions/{id}/deploy` | refused before anything is read, written or queued |
| A request stored by an earlier version: vote, `/execute`, resubmission | refused before the claim; nothing runs |
| The registered executor | definitive failure; nothing runs |
| `POST /deployments` or `/redeploy` for an `app-factory-*` template | refused before a request is stored |
| `DeploymentService.create_deployment` for an `app-factory-*` template | refused before a bucket or record |

An old request can still be denied or left to expire. Approving it runs nothing, and its review
says so.

Not covered: someone with AWS permission to start the state machine or the CodeBuild project
directly. That is controlled by IAM, not by this backend.

## Restoring it

Do not remove the refusal on its own. The replacement has four separate steps:

1. **Generate.** A build with its own role that can call the model and write to one artifact
   location. It cannot apply Terraform, push images, pass roles or read other secrets. Its input is
   the approved submission content, passed by value or by digest, never re-read from the table.
2. **Freeze.** The output (code, Terraform, Dockerfile, lock files) becomes one immutable archive
   with a SHA-256 digest and a versioned S3 object. Static checks and a Terraform plan run on that
   archive.
3. **Review and approve.** A new `application:deploy` request, separate from the one that allowed
   generation. The payload holds the archive digest, the S3 version and the model routing. The
   approval review shows the file list, the plan and the digest. This request always needs a
   person: policy must not auto-approve it, and the requester cannot approve it.
4. **Deploy.** The deploy build fetches that S3 version, checks the digest and runs only that. It
   does not call a model. A changed digest is a new request. It uses the ready LLM gateway, or
   states direct Bedrock, the same way Foundry does.

Tests that must exist before the refusal goes: changing the archive, the submission or the routing
after approval runs nothing; auto-approve cannot apply; the generation role cannot deploy.
`backend/tests/test_secure_app_factory_deploy_disabled.py` lists the ways in that need the same
proof.
