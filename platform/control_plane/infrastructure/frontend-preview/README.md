# Frontend preview on AWS

All endpoints/account identifiers in this guide are examples. Resolve actual values
from CloudFormation outputs and the operator-local backend deployment receipt.

Live preview: https://frontend.example.com/

Stack: `ck-agentic-platform-web`, account `123456789012`, region `us-east-1`.

This stack serves the built control-plane UI over HTTPS using a private, encrypted,
versioned S3 bucket and CloudFront with origin access control. Its `BackendApiDomain`
parameter now connects `/api/*` to the authenticated backend described in
[the backend deployment guide](../aws-backend/README.md). The companion backend
stacks own ECS, Cognito, PostgreSQL, DynamoDB, and artifact storage.

The production frontend build includes the companion Cognito pool and client IDs.
Keep those public build variables configured when rebuilding so a future upload
continues to show sign-in. `VITE_API_URL` stays empty for same-origin routing.

Deployed using the `default` AWS profile in `us-east-1`:

```sh
aws cloudformation deploy --profile default --region us-east-1 \
  --stack-name ck-agentic-platform-web \
  --template-file platform/control_plane/infrastructure/frontend-preview/cloudformation.json \
  --parameter-overrides BackendApiDomain=API_ID.execute-api.us-east-1.amazonaws.com
aws cloudformation describe-stacks --profile default --region us-east-1 \
  --stack-name ck-agentic-platform-web --query 'Stacks[0].Outputs'
```

Build the frontend with `npm run build` from `platform/control_plane/frontend`, then
upload assets before `index.html`. Keep prior hashed assets to preserve open sessions.
Use `public,max-age=31536000,immutable` for hashed assets and
`no-cache,must-revalidate` for `index.html` and the release stamp. Invalidate
`/`, `/index.html`, and `/build-info.json` after publishing. CloudFront rewrites frontend
navigation paths to `index.html` so React routes load directly.

Verify the deployed release stamp, asset hashes, and theme selection after deployment.
The release stamp identifies the base commit and records that the dark-mode changes
were uncommitted when deployed. S3 versioning retains earlier object versions for
rollback. Redeploy the previous build and invalidate the entry points if smoke tests fail.
The bucket is retained if the CloudFormation stack is deleted; remove it separately
when preview content is no longer needed.
