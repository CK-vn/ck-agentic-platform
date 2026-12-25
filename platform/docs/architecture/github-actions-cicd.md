# GitHub Actions CI/CD for the control plane

How the control plane itself is tested and released. Applications that users deploy *from*
the control plane go through a different pipeline: [cicd-pipeline.md](cicd-pipeline.md).

| Workflow | Starts on | Does |
|---|---|---|
| [`ci.yml`](../../../.github/workflows/ci.yml) | every PR, push to `main`, manual | Tests and builds. No AWS access |
| [`deploy-control-plane.yml`](../../../.github/workflows/deploy-control-plane.yml) | manual, from `main` | Releases one commit to the existing stacks |
| [`rollback-control-plane.yml`](../../../.github/workflows/rollback-control-plane.yml) | manual, from `main` | Restores what was live before a given deployment |

Releases replace the backend image and the frontend files. They never run Terraform or
CloudFormation, and never touch gateways or reference applications.

> **Status:** the scripts and workflow syntax are tested. No deployment or rollback has run
> on AWS yet; the setup below comes first.

## CI

`CI required` is the only check to require on `main`. It always reports, and passes only if
every job the change needs has passed. A docs-only PR skips the suites and still gets it.

| Job | Runs on a PR when it changes | Checks |
|---|---|---|
| Pipeline scripts | always | Script tests, actionlint, shellcheck |
| Frontend | frontend, `backend/src`, the offerings registry | Typecheck, tests, build |
| Backend | anything in `platform/control_plane` or `applications` | Lock is current, tests |
| Backend image | anything the Dockerfile copies | Builds, starts, answers `/ping`. The run keeps the image and its identity for 5 days, except for forks |
| Infrastructure | `infrastructure`, backend settings | cfn-lint, templates match `generate.py`, `terraform validate` |

The path rules are wide because the suites read each other's sources. Pushes to `main`,
manual runs and changes under `.github/` run everything.

**No AWS access.** Backend tests use made-up credentials. A few still send requests, which
AWS rejects. The live probes in `backend/scripts` are not run.

**Backend dependencies** come from `backend/requirements.lock`, in CI and in the image.
After editing `requirements.txt` or `requirements.constraints.txt`, run
`.github/scripts/lock-backend.sh` and commit the result.

**Known failures.** The full suites always run and every test must pass:
[`known-failures.json`](../../../.github/ci/known-failures.json) is empty. If a failure ever has
to be tolerated, list it there with a reason, an owner and an expiry date. CI still turns red
if any other test fails, if a listed test fails differently, if it starts passing (delete the
entry), or when it expires.

## Deploy

```sh
gh workflow run deploy-control-plane.yml --ref main -f sha=FULL_40_CHARACTER_SHA
```

1. **Check the commit.** It must be on `main`, have arrived through a merged PR, and have a
   passing CI run on `main` for exactly that SHA. Only the newest commit of each push gets a
   run. The `production` environment must have a reviewer and accept only `main`.
2. **Build** the image and the frontend from that commit, in jobs without AWS access.
3. **Wait for approval**, then assume the release role through OIDC.
4. **Preflight.** Compare the artifacts with the commit, the task's CPU architecture and the
   running Cognito settings. Record the live task definition, the image digest its tasks are
   actually running, and the S3 object versions. Stop if the tasks run different images or
   ECR no longer has that image.
5. **Backend.** Push the image, register a copy of the live task definition with only the
   image digest changed, and wait. If ECS falls back to the old revision, the run fails.
6. **Frontend.** Upload hashed assets (cached for a year), then other files, then
   `index.html` (always revalidated). Old assets stay for open tabs. Invalidate CloudFront.
7. **Smoke test.** The site must serve this build's `index.html`, script and commit stamp;
   `/api/v1/ping` must answer; an anonymous `/api/v1/users/me` must be rejected.

A failed run **does not undo itself**. Its summary shows what changed and the rollback
command. Deployments and rollbacks queue behind each other and are never cancelled
automatically. Do not cancel one by hand while it is releasing.

## Roll back

```sh
gh workflow run rollback-control-plane.yml --ref main -f run_id=DEPLOYMENT_RUN_ID
```

This restores the frontend versions, task settings and exact image that were live before that
deployment, then smoke tests them. It needs the same approval. It refuses to start if
something newer is live, so undo deployments newest first. If a deployment was re-run, pass
`-f attempt=N`, again newest first. A rollback that stopped part-way can be run again.

The old task definition is reused only if it is still active and names its image by digest.
Otherwise (a tag may have moved, or the revision was deregistered) the rollback registers a
copy with the image pinned to the recorded digest. It does this before touching the frontend.
Either way it fails unless every running task reports that digest.

After a failed deployment, roll back **before** deploying again. Otherwise the next run
records the half-released state as its starting point.

Limits:

- The database is not rolled back.
- ECR keeps the newest ten images. The rollback stops before changing anything if the old
  image is gone.
- If the old task definition was **deleted**, not just deregistered, the rollback stops before
  changing anything. Its settings are not in the recorded state, which is public, because they
  can contain secrets.
- The recorded state is kept for 90 days. After that, or if GitHub is unavailable, use the
  AWS CLI:

  ```sh
  # Only if FAMILY:REVISION names its image by digest. Otherwise register a copy that does.
  aws ecs update-service --cluster CLUSTER --service SERVICE --task-definition FAMILY:REVISION
  aws s3api list-object-versions --bucket BUCKET --prefix index.html
  aws s3api copy-object --bucket BUCKET --key index.html \
    --copy-source 'BUCKET/index.html?versionId=VERSION'
  aws cloudfront create-invalidation --distribution-id DISTRIBUTION --paths '/*'
  ```

## Updating the backend CloudFormation stack

Releases register task definitions outside CloudFormation, so the service stack's `ImageUri`
parameter goes stale. Reusing its previous value would **bring back an old image**. Before
updating that stack, read the live image and pass it as `ImageUri`:

```sh
TASK=$(aws ecs describe-services --cluster ck-agentic-platform --services backend \
  --query 'services[0].taskDefinition' --output text)
aws ecs describe-task-definition --task-definition "$TASK" \
  --query "taskDefinition.containerDefinitions[?name=='backend'].image" --output text
```

## One-time setup

Needs an AWS administrator and a GitHub repository administrator. Capital-letter words are
placeholders.

### 1. AWS role

[`release-role.yaml`](../../control_plane/infrastructure/github-oidc/release-role.yaml)
creates the only identity the workflows use. Only jobs from this repository, on `main`, in
the `production` environment can assume it. There are no access keys.

It can push to one ECR repository, register revisions of one task family, update one ECS
service, add objects to one bucket and invalidate one distribution. It cannot delete
anything. It can still run any image with the backend's task role, so treat approving a
deployment as granting that role's access.

```sh
gh api repos/CK-vn/ck-agentic-platform --jq '{owner: .owner.id, repository: .id}'
aws iam list-open-id-connect-providers   # is token.actions.githubusercontent.com there?
aws ecs describe-task-definition --task-definition ck-agentic-platform \
  --query 'taskDefinition.[taskRoleArn,executionRoleArn]'
aws cloudformation describe-stacks --stack-name ck-agentic-platform-web --query 'Stacks[0].Outputs'

aws cloudformation deploy --stack-name ck-agentic-platform-github-release \
  --template-file platform/control_plane/infrastructure/github-oidc/release-role.yaml \
  --capabilities CAPABILITY_IAM --no-execute-changeset \
  --parameter-overrides GitHubOwnerId=OWNER_ID GitHubRepositoryId=REPOSITORY_ID \
    TaskRoleArn=TASK_ROLE_ARN ExecutionRoleArn=EXECUTION_ROLE_ARN \
    FrontendBucket=BUCKET DistributionId=DISTRIBUTION \
    ExistingOidcProviderArn=PROVIDER_ARN
```

Leave `ExistingOidcProviderArn` out if the account has no GitHub provider yet. Review the
change set, then run the command again without `--no-execute-changeset`. If the
service stack ever replaces its roles, update the two role parameters.

This repository's OIDC tokens use GitHub's
[immutable subject format](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims),
which contains those numeric IDs. A trust policy written for `repo:CK-vn/ck-agentic-platform:…`
would never match.

### 2. GitHub environment

Create it **before** the first deployment. GitHub creates a missing environment with no
protection as soon as a workflow names it; the deploy workflow checks for this and refuses.

```sh
gh api -X PUT repos/CK-vn/ck-agentic-platform/environments/production --input - <<'JSON'
{
  "reviewers": [{"type": "User", "id": REVIEWER_ID}],
  "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}
}
JSON
gh api -X POST repos/CK-vn/ck-agentic-platform/environments/production/deployment-branch-policies \
  -f name=main -f type=branch
```

With two or more reviewers, also set `"prevent_self_review": true`.

### 3. Configuration

| Name | Kind | Value |
|---|---|---|
| `VITE_COGNITO_USER_POOL_ID`, `VITE_COGNITO_CLIENT_ID` | repository variable | `UserPoolId`, `UserClientId` of the core stack |
| `AWS_REGION` | `production` variable | Region of the stacks |
| `ECR_REPOSITORY` | `production` variable | Repository name, without the registry |
| `ECS_CLUSTER`, `ECS_SERVICE` | `production` variable | Outputs of the service stack |
| `AWS_RELEASE_ROLE_ARN` | `production` secret | Output of the role stack |
| `AWS_ACCOUNT_ID` | `production` secret | 12-digit account ID |
| `FRONTEND_BUCKET`, `CLOUDFRONT_DISTRIBUTION_ID` | `production` secret | Outputs of the frontend stack |
| `SITE_URL` | `production` secret | `https://` origin of the site, no trailing slash |

```sh
gh variable set VITE_COGNITO_USER_POOL_ID --body VALUE
gh variable set AWS_REGION --env production --body us-east-1
gh secret set AWS_ACCOUNT_ID --env production   # prompts for the value
```

None of these is a credential. Account details are stored as secrets only so that GitHub
masks them: this repository's logs are public. `VITE_*` values are compiled into the public
bundle, so never put a secret in one. The build jobs read them as repository variables
because using the environment there would ask for a second approval.

### 4. Branch protection

`main` is currently unprotected. After the first CI run, require a pull request with one
approval and the `CI required` check. Until then the deploy gate proves that a commit came
through a merged PR and passed CI, but **not that anyone reviewed it**.
