#!/bin/bash
set -euo pipefail

echo "=== Shopping Concierge Agent Destroy ==="

# Read parameters from tfvars if present
if [ -f deploy.auto.tfvars.json ]; then
  export AWS_REGION=$(python3 -c "import json; print(json.load(open('deploy.auto.tfvars.json')).get('aws_region','us-east-1'))")
  DEPLOY_NAME=$(python3 -c "import json; print(json.load(open('deploy.auto.tfvars.json')).get('project_name','shopping'))")
else
  DEPLOY_NAME="shopping"
fi

# Sanitize identifier the same way deploy.sh does so stack/parameter names match.
AMPLIFY_ID=$(printf '%s' "$DEPLOY_NAME" | LC_ALL=C tr '[:upper:]' '[:lower:]' | LC_ALL=C tr -cd 'a-z0-9' | cut -c1-14)
if [ -z "$AMPLIFY_ID" ]; then
  echo "ERROR: project_name needs at least one letter or digit" >&2
  exit 1
fi
echo "Destroy target: $DEPLOY_NAME (deployment id: $AMPLIFY_ID) in $AWS_REGION"

# Override deployment config so CDK finds the right stacks
echo "{\"deploymentId\": \"$AMPLIFY_ID\"}" > deployment-config.json

# Install dependencies
npm install
cd amplify && npm install && cd ..

# Install CDK if not present
npm install -g aws-cdk typescript ts-node

# Destroy in reverse order of deployment

# Step 1: Frontend
echo "=== Step 1/4: Destroying frontend stack ==="
cd infrastructure/frontend-stack && npm install
npx cdk destroy "FrontendStack-${AMPLIFY_ID}" --force
cd ../..

# Step 2: Agent (Runtime + Gateway + Memory)
echo "=== Step 2/4: Destroying agent stack ==="
cd infrastructure/agent-stack && npm install
npx cdk destroy "AgentStack-${AMPLIFY_ID}" --force
cd ../..

# Step 3: MCP Servers (Cart + Shopping)
echo "=== Step 3/4: Destroying MCP server stacks ==="
cd infrastructure/mcp-servers && npm install
npx cdk destroy --all --force
cd ../..

# Step 4: Amplify Backend (Cognito, DynamoDB, AppSync)
echo "=== Step 4/4: Destroying Amplify backend ==="
npx ampx sandbox delete --yes 2>&1 || echo "Warning: ampx sandbox delete failed, falling back to CloudFormation delete"
# Whatever ampx reported, no Amplify root stack may remain. A stack that will not delete
# fails the job: CloudFormation deletes are safe to retry, and "destroyed" must mean gone.
AMPLIFY_STACKS=$(aws cloudformation list-stacks \
  --query "StackSummaries[?starts_with(StackName, \`amplify-sampleconciergeagent-${AMPLIFY_ID}-sandbox\`) && !contains(StackName, \`NestedStack\`) && StackStatus != \`DELETE_COMPLETE\`].StackName" \
  --output text --region "${AWS_REGION}")
for AMPLIFY_STACK in $AMPLIFY_STACKS; do
  [ "$AMPLIFY_STACK" = "None" ] && continue
  echo "Deleting Amplify root stack: $AMPLIFY_STACK"
  aws cloudformation delete-stack --stack-name "$AMPLIFY_STACK" --region "${AWS_REGION}"
  aws cloudformation wait stack-delete-complete --stack-name "$AMPLIFY_STACK" --region "${AWS_REGION}"
done

# Clean up SSM parameter
echo "Cleaning up SSM parameters..."
aws ssm delete-parameter \
  --name "/concierge-agent/${AMPLIFY_ID}/serp-api-key" \
  --region "${AWS_REGION}" 2>/dev/null || echo "SSM parameter already deleted or not found"

# Write outputs
echo '{"deployment_id":"'"${DEPLOYMENT_ID:-unknown}"'","status":"destroyed"}' > /tmp/outputs.json

echo "=== Destroy complete ==="
