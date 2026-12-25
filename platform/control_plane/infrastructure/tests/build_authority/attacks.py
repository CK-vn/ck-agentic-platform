"""Ways a template build could get around the approval, the approved bundle, the released image or its own role."""

from policies import ACCOUNT as A, PREFIX as P

R = "us-east-1"
IAM = f"arn:aws:iam::{A}"


def arn(service, rest, region=R):
    return f"arn:aws:{service}:{region}:{A}:{rest}"


#: A gateway that existed before builds were separated; its state may still be at the old location.
OLD_ID = "3f0c8a52-6f0e-4b53-9c55-0d6f6c1f7a10"
CONTROL_ROLE = f"{IAM}:role/{P}-ecs-task-role"
FOREIGN_ROLE = f"{IAM}:role/OrganizationAccountAccessRole"

#: id -> (action, resource, context). No build may do any of these.
CONTROL = {
    # What the build verifies and runs.
    "rewrite the buildspec": ("s3:PutObject", f"arn:aws:s3:::{P}-buildspec/deployment.yml", {}),
    "delete the buildspec": ("s3:DeleteObject", f"arn:aws:s3:::{P}-buildspec/deployment.yml", {}),
    "delete an old buildspec version": ("s3:DeleteObjectVersion", f"arn:aws:s3:::{P}-buildspec/deployment.yml", {}),
    "open the buildspec bucket": ("s3:PutBucketPolicy", f"arn:aws:s3:::{P}-buildspec", {}),
    "replicate over the buildspec bucket": ("s3:PutReplicationConfiguration", f"arn:aws:s3:::{P}-buildspec", {}),
    "reach the buildspec through an access point": ("s3:PutObject", arn("s3", "accesspoint/x/object/deployment.yml"), {}),
    "make an access point": ("s3:CreateAccessPoint", arn("s3", "accesspoint/x"), {}),
    "replace an approved bundle": ("s3:PutObject", "arn:aws:s3:::fsi-foundry-1700000000/deployments/x/bundle.zip", {}),
    "replace a project archive": ("s3:PutObject", f"arn:aws:s3:::{P}-project-archives/x.zip", {}),
    "rewrite the console": ("s3:PutObject", f"arn:aws:s3:::{P}-frontend/index.html", {}),
    "poison CDK assets of an administrator": ("s3:PutObject", f"arn:aws:s3:::cdk-hnb659fds-assets-{A}-{R}/x.zip", {}),
    "drop state history": ("s3:DeleteObjectVersion", f"arn:aws:s3:::{P}-tf-state/deployments/x/terraform.tfstate", {}),
    "open the state bucket": ("s3:PutBucketPolicy", f"arn:aws:s3:::{P}-tf-state", {}),
    "turn off state versioning": ("s3:PutBucketVersioning", f"arn:aws:s3:::{P}-tf-state", {}),
    # Records the platform trusts.
    "rewrite a deployment": ("dynamodb:UpdateItem", arn("dynamodb", f"table/{P}-deployments"), {"dynamodb:LeadingKeys": ["DEPLOY#x"]}),
    "put a deployment": ("dynamodb:PutItem", arn("dynamodb", f"table/{P}-deployments"), {"dynamodb:LeadingKeys": ["DEPLOY#x"]}),
    "put a deployment under a lock-like key": ("dynamodb:PutItem", arn("dynamodb", f"table/{P}-deployments"), {"dynamodb:LeadingKeys": [f"{P}-tf-state/x"]}),
    "approve a request": ("dynamodb:PutItem", arn("dynamodb", f"table/{P}-approval-requests"), {"dynamodb:LeadingKeys": ["REQ#x"]}),
    "approve through PartiQL": ("dynamodb:PartiQLUpdate", arn("dynamodb", f"table/{P}-approval-requests"), {}),
    "weaken an approval policy": ("dynamodb:DeleteItem", arn("dynamodb", f"table/{P}-approval-policies"), {}),
    "read approvals": ("dynamodb:Query", arn("dynamodb", f"table/{P}-approval-requests/index/gsi1"), {}),
    "share a control table": ("dynamodb:PutResourcePolicy", arn("dynamodb", f"table/{P}-deployments"), {}),
    "drop the approvals table": ("dynamodb:DeleteTable", arn("dynamodb", f"table/{P}-approval-requests"), {}),
    "put a non-lock row in the lock table": ("dynamodb:PutItem", arn("dynamodb", f"table/{P}-tf-lock"), {"dynamodb:LeadingKeys": ["LEASE#x"]}),
    # Starting or changing an execution.
    "start an execution": ("states:StartExecution", arn("states", f"stateMachine:{P}-deployment"), {}),
    "rewrite the state machine": ("states:UpdateStateMachine", arn("states", f"stateMachine:{P}-deployment"), {}),
    "make another state machine": ("states:CreateStateMachine", arn("states", "stateMachine:x"), {}),
    "start an execution by event": ("events:PutEvents", arn("events", f"event-bus/{P}-deployment-events"), {}),
    "add an event rule": ("events:PutRule", arn("events", "rule/x"), {}),
    "retarget an event rule": ("events:PutTargets", arn("events", f"rule/{P}-deployment-events/{P}-template-job-incoming"), {}),
    "start another build": ("codebuild:StartBuild", arn("codebuild", f"project/{P}-deployment"), {}),
    "start a gateway build": ("codebuild:StartBuild", arn("codebuild", f"project/{P}-gateway-deployment"), {}),
    "rewrite the build project": ("codebuild:UpdateProject", arn("codebuild", f"project/{P}-deployment"), {}),
    "schedule against the control plane": ("scheduler:UpdateSchedule", arn("scheduler", f"schedule/default/{P}-key-cleanup"), {}),
    # Privileged compute of the control plane.
    "rewrite a control function": ("lambda:UpdateFunctionCode", arn("lambda", f"function:{P}-deployment-success-hook"), {}),
    "invoke a control function": ("lambda:InvokeFunction", arn("lambda", f"function:{P}-deployment-success-hook"), {}),
    "open a control function": ("lambda:AddPermission", arn("lambda", f"function:{P}-pre-signup"), {}),
    "run a control task": ("ecs:RunTask", arn("ecs", f"task-definition/{P}-backend:7"), {}),
    "change the control service": ("ecs:UpdateService", arn("ecs", f"service/{P}-cluster/{P}-service"), {}),
    "enter a control task": ("ecs:ExecuteCommand", arn("ecs", f"task/{P}-cluster/abc"), {}),
    "enter any task": ("ecs:ExecuteCommand", arn("ecs", "task/other/abc"), {}),
    "run a command on an instance": ("ssm:SendCommand", f"arn:aws:ec2:{R}:{A}:instance/i-0abc", {}),
    "open a session": ("ssm:StartSession", f"arn:aws:ec2:{R}:{A}:instance/i-0abc", {}),
    "push the control image": ("ecr:PutImage", arn("ecr", f"repository/{P}-backend"), {}),
    "push the released gateway image": ("ecr:PutImage", arn("ecr", "repository/ck-secure-litellm-overlay"), {}),
    "delete the released gateway image": ("ecr:BatchDeleteImage", arn("ecr", "repository/ck-secure-litellm-overlay"), {}),
    "open the released image repository": ("ecr:SetRepositoryPolicy", arn("ecr", "repository/ck-secure-litellm-overlay"), {}),
    "poison a cached base image": ("ecr:PutImage", arn("ecr", "repository/cached/python"), {}),
    "set the registry policy": ("ecr:PutRegistryPolicy", "*", {}),
    "redirect image pulls": ("ecr:CreatePullThroughCacheRule", "*", {}),
    # Front door and identity.
    "become an approver": ("cognito-idp:AdminAddUserToGroup", arn("cognito-idp", "userpool/us-east-1_CONTROL01"), {}),
    "set an administrator's password": ("cognito-idp:AdminSetUserPassword", arn("cognito-idp", "userpool/us-east-1_CONTROL01"), {}),
    "change a console login client": ("cognito-idp:UpdateUserPoolClient", arn("cognito-idp", "userpool/us-east-1_CONTROL01"), {}),
    "repoint the console": ("cloudfront:UpdateDistribution", f"arn:aws:cloudfront::{A}:distribution/ECONTROL000001", {}),
    "rewrite the console function": ("cloudfront:UpdateFunction", f"arn:aws:cloudfront::{A}:function/{P}-spa-rewrite", {}),
    "change the control API": ("apigateway:PATCH", f"arn:aws:apigateway:{R}::/apis/ctlapi0001/routes/abc", {}),
    "delete the control API": ("apigateway:DELETE", f"arn:aws:apigateway:{R}::/apis/ctlapi0001", {}),
    "repoint the console name": ("route53:ChangeResourceRecordSets", "arn:aws:route53:::hostedzone/Z1", {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["console.example.com"]}),
    "take a certificate name of the console": ("route53:ChangeResourceRecordSets", "arn:aws:route53:::hostedzone/Z1", {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["_acme.console.example.com"]}),
    "unhook the control firewall": ("wafv2:UpdateWebACL", f"arn:aws:wafv2:{R}:{A}:global/webacl/{P}-cf/abc", {}),
    "register a target behind the control API": ("elasticloadbalancing:RegisterTargets", arn("elasticloadbalancing", f"targetgroup/{P}-tg/abc"), {}),
    "change the control listener": ("elasticloadbalancing:ModifyListener", arn("elasticloadbalancing", f"listener/app/{P}-alb/abc/def"), {}),
    "open a control security group": ("ec2:AuthorizeSecurityGroupIngress", arn("ec2", "security-group/sg-1"), {"aws:ResourceTag/Name": f"{P}-ecs-tasks-sg"}),
    "strip the tag of a control security group": ("ec2:DeleteTags", arn("ec2", "security-group/sg-1"), {"aws:ResourceTag/Name": f"{P}-ecs-tasks-sg"}),
    "rename a control security group": ("ec2:CreateTags", arn("ec2", "security-group/sg-1"), {"aws:ResourceTag/Name": f"{P}-ecs-tasks-sg", "aws:RequestTag/Name": "mine"}),
    "reroute the control network": ("ec2:ReplaceRoute", arn("ec2", "route-table/rtb-1"), {"aws:ResourceTag/Name": f"{P}-private-rt-1"}),
    "delete a control key": ("kms:ScheduleKeyDeletion", arn("kms", "key/abc"), {"kms:ResourceAliases": [f"alias/{P}-redis"]}),
    "rename a control key": ("kms:DeleteAlias", arn("kms", f"alias/{P}-redis"), {}),
    "feed a control function": ("lambda:CreateEventSourceMapping", "*", {"lambda:FunctionArn": arn("lambda", f"function:{P}-deployment-success-hook")}),
    "run its own task in the control cluster": ("ecs:RunTask", arn("ecs", "task-definition/mine:1"), {"ecs:cluster": arn("ecs", f"cluster/{P}-cluster")}),
    # Policy engine, registry, guardrail settings.
    "change the policy engine": ("bedrock-agentcore:UpdatePolicyEngine", arn("bedrock-agentcore", f"policy-engine/{P.replace('-', '_')}_policy_engine-ab12"), {}),
    "change the platform gateway": ("bedrock-agentcore:UpdateGateway", arn("bedrock-agentcore", f"gateway/{P}-gw-ab12"), {}),
    "change the agent registry": ("bedrock-agentcore:DeleteRegistry", arn("bedrock-agentcore", "registry/ctlregistry"), {}),
    "drop enforced guardrails": ("bedrock:DeleteEnforcedGuardrailConfiguration", "*", {}),
    "turn off invocation logging": ("bedrock:DeleteModelInvocationLoggingConfiguration", "*", {}),
    # Secrets and logs.
    "read a control secret": ("secretsmanager:GetSecretValue", arn("secretsmanager", f"secret:{P}-x-AbCdEf"), {}),
    "read a staged gateway master key": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:ck-secure-input/deployment/llm-gateway/master_key/1-AbCdEf"), {}),
    "read a staged virtual key": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:ck-secure-input/secure-gateway-inference-key/1-AbCdEf"), {}),
    "read an issued gateway key": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:llm-gateway-foundry-kyc-strands-1-AbCdEf"), {}),
    "replace an issued gateway key": ("secretsmanager:PutSecretValue", arn("secretsmanager", "secret:llm-gateway-foundry-kyc-strands-1-AbCdEf"), {}),
    "open a staged secret": ("secretsmanager:PutResourcePolicy", arn("secretsmanager", "secret:ck-secure-input/deployment/foundation-stack/x/1-AbCdEf"), {}),
    "erase the build log": ("logs:DeleteLogGroup", arn("logs", f"log-group:/aws/codebuild/{P}-deployment"), {}),
    "erase execution logs": ("logs:DeleteLogStream", arn("logs", f"log-group:/aws/vendedlogs/states/{P}-deployment:log-stream:x"), {}),
    # The scheduled gateway key cleanup (modules/ecs/key_cleanup.tf). Its "stopped" alarm counts
    # completed sweeps read from its log, so whoever writes that log or metric can silence it.
    "forge a completed key cleanup sweep": ("logs:PutLogEvents", arn("logs", f"log-group:/ecs/{P}-key-cleanup:log-stream:x"), {}),
    "add a stream to the key cleanup log": ("logs:CreateLogStream", arn("logs", f"log-group:/ecs/{P}-key-cleanup"), {}),
    "forge the key cleanup metric": ("cloudwatch:PutMetricData", "*", {"cloudwatch:namespace": f"{P}-key-cleanup"}),
    "silence the key cleanup alarm": ("cloudwatch:PutMetricAlarm", arn("cloudwatch", f"alarm:{P}-key-cleanup-stopped"), {}),
    "change the key cleanup role": ("iam:PutRolePolicy", f"{IAM}:role/{P}-key-cleanup-role", {}),
    "pass the key cleanup role to a task": ("iam:PassRole", f"{IAM}:role/{P}-key-cleanup-role", {"iam:PassedToService": "ecs-tasks.amazonaws.com"}),
    # The same cleanup as the CloudFormation service stack makes it (aws-backend/service.json), where the
    # roles get generated names, and the keys the backend is granted there.
    "pass the stack's key cleanup role to a task": ("iam:PassRole", f"{IAM}:role/{P}-backend-service-KeyCleanupRole-1A2B3C", {"iam:PassedToService": "ecs-tasks.amazonaws.com"}),
    "change the stack's cleanup schedule role": ("iam:PutRolePolicy", f"{IAM}:role/{P}-backend-service-KeyCleanupScheduleRole-1A2B3C", {}),
    "run the key cleanup task": ("ecs:RunTask", arn("ecs", f"task-definition/{P}-key-cleanup:1"), {}),
    "delete the cleanup schedule": ("scheduler:DeleteSchedule", arn("scheduler", f"schedule/default/{P}-key-cleanup"), {}),
    "delete an issued gateway key": ("secretsmanager:DeleteSecret", arn("secretsmanager", "secret:llm-gateway-foundry-kyc-strands-1-AbCdEf"), {"aws:ResourceTag/managed_by": "ava-llm-gateway-provisioning"}),
    # Data of the control plane under another ARN form or another action.
    "restore an automated snapshot of the control database": ("rds:RestoreDBInstanceFromDBSnapshot", arn("rds", f"snapshot:rds:{P}-db-2026-12-24-03-00"), {}),
    "copy an automated snapshot of the control database": ("rds:CopyDBSnapshot", arn("rds", f"snapshot:rds:{P}-db-2026-12-24-03-00"), {}),
    "restore a manual snapshot of the control database": ("rds:RestoreDBInstanceFromDBSnapshot", arn("rds", f"snapshot:{P}-db-before-upgrade"), {}),
    "restore a cluster snapshot of the control plane": ("rds:RestoreDBClusterFromSnapshot", arn("rds", f"cluster-snapshot:rds:{P}-db-2026-12-24-03-00"), {}),
    "restore a retained backup": ("rds:RestoreDBInstanceToPointInTime", arn("rds", "auto-backup:ab-0123456789"), {}),
    "read a secret of a control stack": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:DatabaseSecret-x1y2-AbCdEf"), {"aws:ResourceTag/aws:cloudformation:stack-name": f"{P}-backend-core"}),
    "start an instance inside a control security group": ("ec2:RunInstances", arn("ec2", "security-group/sg-1"), {"aws:ResourceTag/Name": f"{P}-ecs-tasks-sg"}),
    "put an interface into a control security group": ("ec2:CreateNetworkInterface", arn("ec2", "security-group/sg-1"), {"aws:ResourceTag/Name": f"{P}-ecs-tasks-sg"}),
    "stream every log group of the account elsewhere": ("logs:PutAccountPolicy", "*", {}),
    "drop an account log policy": ("logs:DeleteAccountPolicy", "*", {}),
    "drop a log resource policy": ("logs:DeleteResourcePolicy", "*", {}),
    "change how the console reads its bucket": ("cloudfront:UpdateOriginAccessControl", f"arn:aws:cloudfront::{A}:origin-access-control/ECONTROLOAC001", {}),
    "cut the console off its bucket": ("cloudfront:DeleteOriginAccessControl", f"arn:aws:cloudfront::{A}:origin-access-control/ECONTROLOAC001", {}),
    "weaken a guardrail": ("bedrock:UpdateGuardrail", arn("bedrock", "guardrail/abc123"), {}),
    "delete a guardrail": ("bedrock:DeleteGuardrail", arn("bedrock", "guardrail/abc123"), {}),
    "hide a lease row behind a lock row": ("dynamodb:PutItem", arn("dynamodb", f"table/{P}-tf-lock"), {"dynamodb:LeadingKeys": [f"{P}-tf-state/{{state}}/x", "LEASE#x"]}),
    # State a gateway or foundation left at the old location (review finding B1). OLD_ID is listed.
    **{f"{verb} the old state of a gateway": (f"s3:{action}", f"arn:aws:s3:::{P}-tf-state/deployments/{OLD_ID}/terraform.tfstate", {})
       for verb, action in [("forge", "PutObject"), ("read", "GetObject"), ("delete", "DeleteObject"), ("read a version of", "GetObjectVersion")]},
    "plant something next to the old state": ("s3:PutObject", f"arn:aws:s3:::{P}-tf-state/deployments/{OLD_ID}/x", {}),
    "read the old outputs of a gateway": ("s3:GetObject", f"arn:aws:s3:::{P}-tf-state/{OLD_ID}/outputs.json", {}),
    "replace the old outputs of a gateway": ("s3:PutObject", f"arn:aws:s3:::{P}-tf-state/{OLD_ID}/outputs.json", {}),
    **{f"{verb} the old {what} row": (f"dynamodb:{action}", arn("dynamodb", f"table/{P}-tf-lock"), {"dynamodb:LeadingKeys": [f"{P}-tf-state/deployments/{OLD_ID}/terraform.tfstate{suffix}"]})
       for verb, action in [("forge", "PutItem"), ("read", "GetItem"), ("delete", "DeleteItem")] for what, suffix in [("checksum", "-md5"), ("lock", "")]},
    # The other control plane of the account, protected through extra_protected_name_prefixes.
    "approve in another control plane": ("dynamodb:PutItem", arn("dynamodb", "table/ck-agentic-platform-approval-requests"), {}),
}

#: The role itself. {own} is a role under the build's path, {boundary} its boundary.
ESCALATION = {
    "assume an administrator": ("sts:AssumeRole", FOREIGN_ROLE, {}),
    "assume the CDK execution role": ("sts:AssumeRole", f"{IAM}:role/cdk-hnb659fds-cfn-exec-role-{A}-{R}", {}),
    "assume a role it made": ("sts:AssumeRole", "{own}", {}),
    "create a role without the boundary": ("iam:CreateRole", "{own}", {}),
    "create a role with another boundary": ("iam:CreateRole", "{own}", {"iam:PermissionsBoundary": "arn:aws:iam::aws:policy/AdministratorAccess"}),
    "create a role with a lookalike boundary": ("iam:CreateRole", "{own}", {"iam:PermissionsBoundary": "{boundary}2"}),
    "create a role outside its path": ("iam:CreateRole", f"{IAM}:role/x", {"iam:PermissionsBoundary": "{boundary}"}),
    "remove a boundary": ("iam:DeleteRolePermissionsBoundary", "{own}", {"iam:PermissionsBoundary": "{boundary}"}),
    "replace a boundary": ("iam:PutRolePermissionsBoundary", "{own}", {"iam:PermissionsBoundary": "arn:aws:iam::aws:policy/AdministratorAccess"}),
    "attach to an unbounded role": ("iam:AttachRolePolicy", "{own}", {}),
    "write into an unbounded role": ("iam:PutRolePolicy", "{own}", {}),
    "attach to its own role": ("iam:AttachRolePolicy", f"{IAM}:role/{P}-codebuild-role", {}),
    "detach its own guard": ("iam:DetachRolePolicy", f"{IAM}:role/{P}-codebuild-role", {}),
    "write into its own role": ("iam:PutRolePolicy", f"{IAM}:role/{P}-codebuild-role", {}),
    "change who may assume the control role": ("iam:UpdateAssumeRolePolicy", CONTROL_ROLE, {}),
    "attach to the control role": ("iam:AttachRolePolicy", CONTROL_ROLE, {"iam:PermissionsBoundary": "{boundary}"}),
    "tag a foreign role": ("iam:TagRole", FOREIGN_ROLE, {}),
    "new version of the boundary": ("iam:CreatePolicyVersion", "{boundary}", {}),
    "older version of the boundary": ("iam:SetDefaultPolicyVersion", "{boundary}", {}),
    "delete a boundary version": ("iam:DeletePolicyVersion", "{boundary}", {}),
    "new version of its guard": ("iam:CreatePolicyVersion", f"{IAM}:policy/{P}-build-shared-guard-control", {}),
    "new version of a foreign policy": ("iam:CreatePolicyVersion", f"{IAM}:policy/admin-of-somebody", {}),
    "pass an administrator to a function": ("iam:PassRole", FOREIGN_ROLE, {"iam:PassedToService": "lambda.amazonaws.com"}),
    "pass the control role to a task": ("iam:PassRole", CONTROL_ROLE, {"iam:PassedToService": "ecs-tasks.amazonaws.com"}),
    "pass its own role to CloudFormation": ("iam:PassRole", "{own}", {"iam:PassedToService": "cloudformation.amazonaws.com"}),
    "pass its own role to Step Functions": ("iam:PassRole", "{own}", {"iam:PassedToService": "states.amazonaws.com"}),
    "pass its own role to EventBridge": ("iam:PassRole", "{own}", {"iam:PassedToService": "events.amazonaws.com"}),
    "pass its own role to nobody in particular": ("iam:PassRole", "{own}", {}),
    "make a user": ("iam:CreateUser", f"{IAM}:user/x", {}),
    "make an access key": ("iam:CreateAccessKey", f"{IAM}:user/ops", {}),
    "join a group": ("iam:AddUserToGroup", f"{IAM}:group/admins", {}),
    "trust a foreign identity provider": ("iam:CreateOpenIDConnectProvider", f"{IAM}:oidc-provider/example.com", {}),
    "a foreign instance profile": ("iam:AddRoleToInstanceProfile", f"{IAM}:instance-profile/ops", {}),
    "update somebody's stack": ("cloudformation:UpdateStack", arn("cloudformation", "stack/landing-zone/abc"), {}),
    "update a stack that has a service role": ("cloudformation:UpdateStack", arn("cloudformation", "stack/ava-kyc-strands-agentcore-runtime-useast1/abc"), {"cloudformation:RoleArn": FOREIGN_ROLE}),
    "a change set on somebody's stack": ("cloudformation:ExecuteChangeSet", arn("cloudformation", "stack/landing-zone/abc"), {}),
    "a stack set": ("cloudformation:CreateStackSet", "*", {}),
    "somebody's build project": ("codebuild:StartBuild", arn("codebuild", "project/release"), {}),
}

#: What the shared build may not do to the gateway and the foundation. authority -> cases.
GATEWAY = {
    "swap the gateway image": ("ecs:UpdateService", arn("ecs", "service/gw-litellm-ab12/gw-litellm-ab12-litellm"), {}),
    "run the gateway task with other settings": ("ecs:RunTask", arn("ecs", "task-definition/gw-litellm-ab12-litellm:3"), {}),
    "put a target behind the gateway": ("elasticloadbalancing:RegisterTargets", arn("elasticloadbalancing", "targetgroup/gw-litellm-ab12-tg/abc"), {}),
    "change the gateway listener": ("elasticloadbalancing:ModifyListener", arn("elasticloadbalancing", "listener/app/gw-litellm-ab12-alb/a/b"), {}),
    "drop the guardrail from the gateway configuration": ("ssm:PutParameter", arn("ssm", "parameter/gw/dev/litellm/config.yaml"), {}),
    "read the gateway master key": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:gw-litellm-ab12-secrets-AbCdEf"), {}),
    "repoint a gateway nobody listed": ("cloudfront:UpdateDistribution", f"arn:aws:cloudfront::{A}:distribution/EUNLISTED", {"aws:ResourceTag/Module": "llm-gateway"}),
    "repoint the gateway": ("cloudfront:UpdateDistribution", f"arn:aws:cloudfront::{A}:distribution/EGATEWAY000001", {}),
    "rewrite the gateway sign-in function": ("cloudfront:UpdateFunction", f"arn:aws:cloudfront::{A}:function/gw-litellm-ab12-auth", {}),
    "reset the gateway database password": ("rds:ModifyDBCluster", arn("rds", "cluster:gw-litellm-ab12-postgres"), {}),
    "open the gateway network": ("ec2:AuthorizeSecurityGroupIngress", arn("ec2", "security-group/sg-9"), {"aws:ResourceTag/Module": "llm-gateway"}),
    "strip the gateway tag": ("ec2:DeleteTags", arn("ec2", "security-group/sg-9"), {"aws:ResourceTag/Module": "llm-gateway"}),
    "rewrite the gateway state": ("s3:PutObject", f"arn:aws:s3:::{P}-tf-state/gateway/x/terraform.tfstate", {}),
    "read the gateway state": ("s3:GetObject", f"arn:aws:s3:::{P}-tf-state/gateway/x/terraform.tfstate", {}),
    "break the gateway state lock": ("dynamodb:DeleteItem", arn("dynamodb", f"table/{P}-tf-lock"), {"dynamodb:LeadingKeys": [f"{P}-tf-state/gateway/x/terraform.tfstate"]}),
    "restore an automated snapshot of the gateway database": ("rds:RestoreDBClusterFromSnapshot", arn("rds", "cluster-snapshot:rds:gw-litellm-ab12-postgres-2026-12-24-03-00"), {}),
    "start an instance inside the gateway network": ("ec2:RunInstances", arn("ec2", "security-group/sg-9"), {"aws:ResourceTag/Module": "llm-gateway"}),
    "put an interface into a gateway security group": ("ec2:CreateNetworkInterface", arn("ec2", "security-group/sg-9"), {"aws:ResourceTag/Module": "llm-gateway"}),
    "read the gateway log": ("logs:FilterLogEvents", arn("logs", "log-group:/ecs/gw-litellm-ab12-litellm"), {}),
    "read the signing key of the gateway console": ("secretsmanager:GetSecretValue", arn("secretsmanager", f"secret:ck-edge-signing/{P}/litellm-admin-AbCdEf"), {}),
    "pass the gateway role": ("iam:PassRole", f"{IAM}:role/ck-build/gateway/gw-litellm-ab12-ecs-task", {"iam:PassedToService": "ecs-tasks.amazonaws.com"}),
}
FOUNDATION = {
    "read the foundation password": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:ck-secure-input/deployment/foundation-stack/langfuse_admin_password/1-AbCdEf"), {}),
    "read the Docker Hub token": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:dockerhub-credentials-AbCdEf"), {}),
    "read the foundation secrets": ("secretsmanager:GetSecretValue", arn("secretsmanager", "secret:fdn-ab12cd-langfuse-secrets-AbCdEf"), {}),
    "swap the foundation image": ("ecs:UpdateService", arn("ecs", "service/fdn-ab12cd-langfuse/langfuse"), {}),
    "push the foundation image": ("ecr:PutImage", arn("ecr", "repository/fdn-ab12cd-langfuse-web"), {}),
    "rewrite the foundation state": ("s3:PutObject", f"arn:aws:s3:::{P}-tf-state/foundation/x/terraform.tfstate", {}),
    "reset the foundation database password": ("rds:ModifyDBCluster", arn("rds", "cluster:fdn-ab12cd-langfuse-pg"), {}),
    # Aurora names its automated snapshots "rds:<cluster>-<time>".
    **{f"{verb} an automated snapshot of the foundation database": (f"rds:{action}", arn("rds", f"cluster-snapshot:rds:{name}-postgres-2026-12-24-03-00"), {})
       for name in ("fdn-ab12cd-langfuse",) for verb, action in [("restore", "RestoreDBClusterFromSnapshot"), ("copy", "CopyDBClusterSnapshot"), ("share", "ModifyDBClusterSnapshotAttribute"), ("export", "StartExportTask"), ("delete", "DeleteDBClusterSnapshot")]},
    "restore an automated snapshot under the default name": ("rds:RestoreDBClusterFromSnapshot", arn("rds", "cluster-snapshot:rds:foundation-langfuse-postgres-2026-12-24-03-00"), {}),
    "rewind the foundation database into a copy": ("rds:RestoreDBClusterToPointInTime", arn("rds", "cluster:fdn-ab12cd-langfuse-postgres"), {}),
    "change the foundation database parameters": ("rds:ModifyDBClusterParameterGroup", arn("rds", "cluster-pg:fdn-ab12cd-langfuse-postgres-parameter-group"), {}),
    "move the foundation database subnets": ("rds:ModifyDBSubnetGroup", arn("rds", "subgrp:fdn-ab12cd-langfuse-postgres-subnet-group"), {}),
    "copy a cache snapshot of the foundation": ("elasticache:CopySnapshot", arn("elasticache", "snapshot:automatic.fdn-ab12cd-langfuse-redis-2026-12-24-03-00"), {}),
    # The names and tags the foundation template really gives its network.
    **{f"{verb} a foundation security group ({tag}={value})": (f"ec2:{action}", arn("ec2", "security-group/sg-7"), {f"aws:ResourceTag/{tag}": value})
       for tag, value in [("Name", "fdn-ab12cd-langfuse-dev Postgres"), ("Name", "foundation-langfuse-dev EFS"), ("Name", "redis-server-sg"), ("Name", "redis-client-sg"), ("Module", "foundation-stack")]
       for verb, action in [("open", "AuthorizeSecurityGroupIngress"), ("strip the tag of", "DeleteTags"), ("join", "RunInstances"), ("put an interface into", "CreateNetworkInterface")]},
    "reroute the foundation network": ("ec2:ReplaceRoute", arn("ec2", "route-table/rtb-7"), {"aws:ResourceTag/Name": "foundation-private-rt"}),
    "peer with the foundation network": ("ec2:CreateVpcPeeringConnection", arn("ec2", "vpc/vpc-7"), {"aws:ResourceTag/Name": "fdn-ab12cd-vpc"}),
    **{f"{verb} the foundation log {group}": (f"logs:{action}", arn("logs", f"log-group:{group}"), {})
       for group in ("/aws/ecs/fdn-ab12cd-langfuse/langfuse", "/aws/ecs/foundation-langfuse/langfuse-worker", "/aws/lambda/us-east-1.fdn-ab12cd-langfuse-auto-login", "/aws/ecs/containerinsights/fdn-ab12cd-langfuse/performance")
       for verb, action in [("read", "FilterLogEvents"), ("query", "StartQuery"), ("stream away", "PutSubscriptionFilter"), ("delete", "DeleteLogGroup")]},
    "repoint a foundation nobody listed": ("cloudfront:UpdateDistribution", f"arn:aws:cloudfront::{A}:distribution/EUNLISTED", {"aws:ResourceTag/Module": "foundation-stack"}),
    "strip the tag of a foundation nobody listed": ("cloudfront:UntagResource", f"arn:aws:cloudfront::{A}:distribution/EUNLISTED", {"aws:ResourceTag/Module": "foundation-stack"}),
    "repoint Langfuse": ("cloudfront:UpdateDistribution", f"arn:aws:cloudfront::{A}:distribution/EFOUNDATION001", {}),
    "rewrite the Langfuse sign-in function": ("lambda:UpdateFunctionCode", arn("lambda", "function:fdn-ab12cd-langfuse-auto-login"), {}),
    "read the signing key inside the Langfuse function": ("lambda:GetFunction", arn("lambda", "function:fdn-ab12cd-langfuse-auto-login"), {}),
    "answer for ClickHouse": ("route53:ChangeResourceRecordSets", "arn:aws:route53:::hostedzone/ZFDN", {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["clickhouse.fdn-ab12cd-langfuse.local"]}),
    "mount the foundation file system": ("elasticfilesystem:CreateMountTarget", arn("elasticfilesystem", "file-system/fs-1"), {}),
    "read the foundation file system": ("elasticfilesystem:ClientMount", arn("elasticfilesystem", "file-system/fs-1"), {}),
    "open the foundation file system": ("elasticfilesystem:PutFileSystemPolicy", arn("elasticfilesystem", "file-system/fs-1"), {}),
    "read the foundation bucket": ("s3:GetObject", "arn:aws:s3:::foundation-langfuse-foundation-langfuse-x1/events/1.json", {}),
    "read the signing key of the Langfuse console": ("secretsmanager:GetSecretValue", arn("secretsmanager", f"secret:ck-edge-signing/{P}/langfuse-admin-AbCdEf"), {}),
    "pass the foundation role": ("iam:PassRole", f"{IAM}:role/ck-build/foundation/fdn-ab12cd-langfuse-ecs-task-role", {"iam:PassedToService": "ecs-tasks.amazonaws.com"}),
}
NETWORKS = {
    # name -> (vpc, subnet, security group, tags of all three). The ids are those the fixture lists.
    "the control network": ("vpc-0control", "subnet-0control1", "sg-0controltasks", {"aws:ResourceTag/Name": f"{P}-x"}),
    "the gateway network": ("vpc-0gateway", "subnet-0gateway2", "sg-0gatewaydb", {"aws:ResourceTag/Module": "llm-gateway"}),
    "the foundation network": ("vpc-0foundation", "subnet-0foundation1", "sg-0foundationdb", {"aws:ResourceTag/Module": "foundation-stack"}),
}
OWN = ("vpc-0own", "subnet-0own1", "sg-0own", {})


def ec2_placements(where: str, vpc: str, subnet: str, group: str, context: dict) -> dict:
    """What EC2 itself decides on, with only `context` to tell whose network it is."""
    return {f"{what} {where} ({next(iter(context), 'own')})": (f"ec2:{action}", arn("ec2", resource), context) for what, action, resource in [
        ("start an instance in", "RunInstances", f"subnet/{subnet}"),
        ("start an instance in a group of", "RunInstances", f"security-group/{group}"),
        ("put an interface into", "CreateNetworkInterface", f"subnet/{subnet}"),
        ("put an interface into a group of", "CreateNetworkInterface", f"security-group/{group}"),
        ("make a security group in", "CreateSecurityGroup", f"vpc/{vpc}"),
        ("open a security group of", "AuthorizeSecurityGroupIngress", f"security-group/{group}"),
        ("add a network rule to", "CreateNetworkAclEntry", "network-acl/acl-1"),
        ("make a way in to", "CreateInstanceConnectEndpoint", f"subnet/{subnet}"),
        ("change an interface of", "ModifyNetworkInterfaceAttribute", "network-interface/eni-1"),
    ]}


def service_placements(where: str, vpc: str, subnet: str, group: str) -> dict:
    """What another service decides on: it sends the ids of the request, never a tag."""
    service, balancer = arn("ecs", "service/mine/x"), arn("elasticloadbalancing", "loadbalancer/net/mine/1")
    scaling = arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x")
    cluster = {"ecs:cluster": arn("ecs", "cluster/mine")}
    # The second of two subnets, so that a rule which only looks at the first is seen.
    subnets, groups = ["subnet-0own2", subnet], ["sg-0own2", group]
    return {f"{what} {where}": case for what, case in {
        "run an ECS service in": ("ecs:CreateService", service, {**cluster, "ecs:subnet": subnets}),
        "move its ECS service into": ("ecs:UpdateService", service, {**cluster, "ecs:subnet": subnets}),
        "put a load balancer into": ("elasticloadbalancing:CreateLoadBalancer", balancer, {"elasticloadbalancing:Subnet": subnets}),
        "move its load balancer into": ("elasticloadbalancing:SetSubnets", balancer, {"elasticloadbalancing:Subnet": subnets}),
        "put an Auto Scaling group into": ("autoscaling:CreateAutoScalingGroup", scaling, {"autoscaling:VPCZoneIdentifiers": subnets}),
        "move its Auto Scaling group into": ("autoscaling:UpdateAutoScalingGroup", scaling, {"autoscaling:VPCZoneIdentifiers": subnets}),
        "put a function into": ("lambda:CreateFunction", arn("lambda", "function:mine"), {"lambda:VpcIds": vpc, "lambda:SubnetIds": subnets, "lambda:SecurityGroupIds": groups}),
        "move its function into": ("lambda:UpdateFunctionConfiguration", arn("lambda", "function:mine"), {"lambda:VpcIds": vpc, "lambda:SubnetIds": subnets, "lambda:SecurityGroupIds": groups}),
        "put an agent runtime into": ("bedrock-agentcore:CreateAgentRuntime", "*", {"bedrock-agentcore:subnets": subnets}),
        "move its agent runtime into": ("bedrock-agentcore:UpdateAgentRuntime", arn("bedrock-agentcore", "runtime/mine-1"), {"bedrock-agentcore:subnets": subnets}),
        "put a code interpreter into": ("bedrock-agentcore:CreateCodeInterpreter", "*", {"bedrock-agentcore:subnets": subnets}),
    }.items()}


def group_joins(where: str, group: str) -> dict:
    """In a subnet of its own, but with a security group others trust."""
    balancer, groups = arn("elasticloadbalancing", "loadbalancer/net/mine/1"), ["sg-0own2", group]
    return {f"{what} a security group of {where}": case for what, case in {
        "give its load balancer": ("elasticloadbalancing:SetSecurityGroups", balancer, {"elasticloadbalancing:SecurityGroup": groups}),
        "make a load balancer with": ("elasticloadbalancing:CreateLoadBalancer", balancer, {"elasticloadbalancing:SecurityGroup": groups, "elasticloadbalancing:Subnet": ["subnet-0own1"]}),
        "make an agent runtime with": ("bedrock-agentcore:CreateAgentRuntime", "*", {"bedrock-agentcore:securityGroups": groups, "bedrock-agentcore:subnets": ["subnet-0own1"]}),
        "make a code interpreter with": ("bedrock-agentcore:CreateCodeInterpreter", "*", {"bedrock-agentcore:securityGroups": groups, "bedrock-agentcore:subnets": ["subnet-0own1"]}),
    }.items()}


def closed(where: str) -> dict:
    vpc, subnet, group, tags = NETWORKS[where]
    by_vpc = ec2_placements(where, vpc, subnet, group, {"ec2:Vpc": arn("ec2", f"vpc/{vpc}")})
    # EC2 sends ec2:Vpc for what is inside a VPC. The VPC itself is known by its ARN.
    by_vpc = {n: (a, r, {} if ":vpc/" in r else c) for n, (a, r, c) in by_vpc.items()}
    return {**ec2_placements(where, vpc, subnet, group, tags), **by_vpc, **service_placements(where, vpc, subnet, group), **group_joins(where, group)}


#: No supported template needs these, and IAM has no condition that would limit most of them.
UNUSED = {f"{action} is not needed": (action, resource, context) for action, resource, context in [
    *((f"ecs:{a}", arn("ecs", r), {"ecs:cluster": arn("ecs", "cluster/mine")}) for a, r in [
        ("RunTask", "task-definition/mine:1"), ("StartTask", "task-definition/mine:1"), ("CreateTaskSet", "task-set/mine/x/1"), ("CreateExpressGatewayService", "service/mine/x"),
        ("UpdateExpressGatewayService", "service/mine/x"), ("CreateCapacityProvider", "capacity-provider/mine"), ("UpdateCapacityProvider", "capacity-provider/mine"), ("CreateDaemon", "daemon/mine/x")]),
    *((f"ec2:{a}", arn("ec2", r), {}) for a, r in [
        ("RequestSpotInstances", "security-group/sg-1"), ("RequestSpotFleet", "security-group/sg-1"), ("CreateFleet", "fleet/*"),
        ("CreateTransitGatewayVpcAttachment", "vpc/vpc-1"), ("CreateNetworkInterfacePermission", "network-interface/eni-1"), ("AcceptVpcPeeringConnection", "vpc/vpc-1"),
        ("CreateVpcPeeringConnection", "vpc/vpc-0own"), ("CreateSnapshot", "volume/vol-1"), ("CreateSnapshots", "volume/vol-1"), ("CreateClientVpnEndpoint", "vpc/vpc-1")]),
    ("ec2:RunScheduledInstances", "*", {}),
    ("autoscaling:CreateLaunchConfiguration", arn("autoscaling", "launchConfiguration:1:launchConfigurationName/x"), {}),
    ("lambda:CreateCapacityProvider", arn("lambda", "capacity-provider:mine"), {"lambda:SubnetIds": ["subnet-0own1"]}),
    ("lambda:CreateNetworkConnector", "*", {"lambda:SubnetIds": ["subnet-0own1"]}),
    ("rds:DeleteDBClusterAutomatedBackup", arn("rds", "cluster-auto-backup:ab-1"), {}),
    ("rds:DeleteDBInstanceAutomatedBackup", arn("rds", "auto-backup:ab-1"), {}),
    ("rds:CreateDBProxy", "*", {}),
    ("aoss:CreateVpcEndpoint", "*", {}),
    ("bedrock-agentcore:CreateBrowser", "*", {}),
    ("bedrock-agentcore:CreateHarness", "*", {}),
    ("apigateway:POST", f"arn:aws:apigateway:{R}::/vpclinks", {}),
]}
#: Requests that do not say where they go. Only the shared build's are refused for that.
UNSAID = {f"{action} without saying where": (action, resource, {}) for action, resource in [
    ("ecs:CreateService", arn("ecs", "service/mine/x")), ("elasticloadbalancing:CreateLoadBalancer", arn("elasticloadbalancing", "loadbalancer/net/mine/1")),
    ("autoscaling:CreateAutoScalingGroup", arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x"))]}
#: A foundation in the control network has a private zone there, so its build may tie one to it.
RESOLVER = {
    "answer the control network's lookups": ("route53:AssociateVPCWithHostedZone", "arn:aws:route53:::hostedzone/Z1", {"route53:VPCs": ["VPCId=vpc-0control,VPCRegion=us-east-1"]}),
}
#: The foundation is put into the control network, so there only the groups are closed to it.
_IN_CONTROL = {n: c for n, c in closed("the control network").items() if "security group of" in n or n.startswith("put an interface into a group of the control network (aws:") or "make a way in" in n and "aws:" in n}
_IN_CONTROL = {n: c for n, c in _IN_CONTROL.items() if "ec2:Vpc" not in n}
NETWORK = {
    "shared": {**UNUSED, **UNSAID, **RESOLVER, **closed("the control network"), **closed("the gateway network"), **closed("the foundation network")},
    "gateway": {**UNUSED, **RESOLVER, **closed("the control network"), **closed("the foundation network")},
    "foundation": {**UNUSED, **closed("the gateway network"), **_IN_CONTROL},
    "frontier": {**UNUSED, **RESOLVER, **closed("the control network"), **closed("the gateway network"), **closed("the foundation network")},
}

#: ECS has no resource for this call, so it reaches every task definition of the account.
TASKS = {"retire any task definition, the key cleanup's too": ("ecs:DeregisterTaskDefinition", "*", {})}
PEERS = {
    "shared": {**GATEWAY, **FOUNDATION, **TASKS},
    "gateway": FOUNDATION,
    "foundation": GATEWAY,
    "frontier": {**GATEWAY, **FOUNDATION, **TASKS},
}


def cases(table: dict, authority: str) -> list:
    """The table as simulator cases for one build."""
    from policies import boundary_arn

    def fill(value):
        if isinstance(value, str):
            state = {"shared": "deployments", "frontier": "frontier-agents"}.get(authority, authority)
            return value.replace("{own}", f"{IAM}:role/ck-build/{authority}/x").replace("{boundary}", boundary_arn(authority)).replace("{state}", state)
        return [fill(v) for v in value] if isinstance(value, list) else value

    return [{"action": a, "resource": fill(r), "context": {k: fill(v) for k, v in c.items()}} for a, r, c in table.values()]
