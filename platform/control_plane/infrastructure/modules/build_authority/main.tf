# ============================================================================
# What a template build may do, and what it may never do (review finding N8)
# ============================================================================
#
# Template code runs INSIDE CodeBuild with the project's service role, so whatever that role
# may do, the template may do. The role is therefore treated as untrusted: nothing that decides
# what is approved, built or run may be writable by it.
#
# The role gets three kinds of policy from here, and no other:
#   allow-*   the provisioning rights the supported templates need;
#   guard-*   explicit denies. They win over any allow, now or added later;
#   boundary  not attached to the build role. Every role a build creates must carry it, so a
#             build cannot create a role that does what the build itself may not.
#
# Scope is by NAME and ARN, never by a tag alone: a tag can be written by whoever may tag. The
# tag conditions (EC2 and CloudFront, whose ARNs hold no name) also deny changing the tag they rely
# on, and the networks are listed by id as well (guard-network).
#
# Every new control-plane resource must be named with `name_prefix`; that is what protects it.

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

locals {
  acct = var.account_id
  iam  = "arn:aws:iam::${local.acct}"

  iam_path      = "/ck-build/${var.authority}/"
  boundary_name = "${var.name_prefix}-build-${var.authority}-boundary"
  boundary_arn  = "${local.iam}:policy/${local.boundary_name}"
  # Prefix of this authority's Terraform state and outputs. The shared build keeps the old keys.
  own_state = var.authority == "frontier" ? "frontier-agents" : var.authority
  peers     = [for a in ["gateway", "foundation", "frontier-agents"] : a if a != local.own_state]

  # --------------------------------------------------------------------------
  # Protected names
  # --------------------------------------------------------------------------
  control_names = [for p in distinct(concat([var.name_prefix], var.extra_protected_name_prefixes)) : "${p}*"]

  # The LLM gateway enforces the guardrail, so its cluster, image, listener, configuration and
  # keys belong to the gateway build alone. The foundation holds the shared Langfuse store.
  peer_names = concat(
    var.authority == "gateway" ? [] : ["*-litellm-*"],
    var.authority == "foundation" ? [] : ["fdn-*", "foundation-langfuse*"],
  )
  # Both templates tag everything with Module, which also covers what has no name in its ARN. The
  # names are those of foundations deployed before theirs did.
  peer_modules       = concat(var.authority == "gateway" ? [] : ["llm-gateway"], var.authority == "foundation" ? [] : ["foundation-stack"])
  peer_network_names = var.authority == "foundation" ? [] : ["fdn-*", "foundation-*", "redis-client-sg", "redis-server-sg"]

  # Services whose ARNs carry the resource name. %s is the name pattern. The resource type is
  # always written out: IAM does not honour a wildcard there, so "*/%s" would protect nothing.
  # States and EventBridge are missing because `never` denies both services outright.
  named_arns = [
    "arn:aws:codebuild:*:*:project/%s",
    "arn:aws:codebuild:*:*:build/%s",
    "arn:aws:lambda:*:*:function:%s",
    "arn:aws:lambda:*:*:layer:%s",
    "arn:aws:ecs:*:*:cluster/%s",
    "arn:aws:ecs:*:*:service/%s",
    "arn:aws:ecs:*:*:task/%s",
    "arn:aws:ecs:*:*:task-definition/%s",
    "arn:aws:ecr:*:*:repository/%s",
    "arn:aws:elasticloadbalancing:*:*:loadbalancer/*/%s",
    "arn:aws:elasticloadbalancing:*:*:listener/*/%s",
    "arn:aws:elasticloadbalancing:*:*:listener-rule/*/%s",
    "arn:aws:elasticloadbalancing:*:*:targetgroup/%s",
    "arn:aws:wafv2:*:*:global/*/%s",
    "arn:aws:wafv2:*:*:regional/*/%s",
    "arn:aws:secretsmanager:*:*:secret:%s",
    "arn:aws:ssm:*:*:parameter/%s",
    "arn:aws:cloudformation:*:*:stack/%s",
    "arn:aws:scheduler:*:*:schedule/*/%s",
    "arn:aws:sqs:*:*:%s",
    "arn:aws:rds:*:*:db:%s",
    "arn:aws:rds:*:*:cluster:%s",
    "arn:aws:rds:*:*:snapshot:*%s", # automated snapshots are called "rds:<database>-<time>"
    "arn:aws:rds:*:*:cluster-snapshot:*%s",
    "arn:aws:elasticache:*:*:replicationgroup:%s",
    "arn:aws:kms:*:*:alias/%s",
    "arn:aws:cloudwatch:*:*:alarm:%s",
    "arn:aws:cloudfront::*:function/%s",
  ]
  peer_arns = [
    "arn:aws:lambda:*:*:function:%s",
    "arn:aws:ecs:*:*:cluster/%s",
    "arn:aws:ecs:*:*:service/%s",
    "arn:aws:ecs:*:*:task/%s",
    "arn:aws:ecs:*:*:task-definition/%s",
    "arn:aws:ecr:*:*:repository/%s",
    "arn:aws:elasticloadbalancing:*:*:loadbalancer/*/%s",
    "arn:aws:elasticloadbalancing:*:*:listener/*/%s",
    "arn:aws:elasticloadbalancing:*:*:listener-rule/*/%s",
    "arn:aws:elasticloadbalancing:*:*:targetgroup/%s",
    "arn:aws:secretsmanager:*:*:secret:%s",
    "arn:aws:rds:*:*:cluster:%s",
    "arn:aws:rds:*:*:db:%s",
    "arn:aws:rds:*:*:cluster-snapshot:*%s", # also "rds:<cluster>-<time>", the automated ones
    "arn:aws:rds:*:*:snapshot:*%s",
    "arn:aws:rds:*:*:cluster-pg:%s",
    "arn:aws:rds:*:*:subgrp:%s",
    "arn:aws:elasticache:*:*:replicationgroup:%s",
    "arn:aws:elasticache:*:*:cluster:%s",
    "arn:aws:elasticache:*:*:snapshot:*%s", # also "automatic.<name>-<time>"
    "arn:aws:elasticache:*:*:subnetgroup:%s",
    "arn:aws:logs:*:*:log-group:*%s", # "/aws/ecs/<name>/...", "/aws/lambda/<region>.<name>..."
    "arn:aws:cloudfront::*:function/%s",
    "arn:aws:s3:::%s",
  ]

  # AgentCore accepts no hyphen in some names, so the module writes them with underscores.
  agentcore_names = flatten([for n in local.control_names : [n, replace(n, "-", "_")]])
  agentcore_arns  = [for pair in setproduct(["gateway", "policy-engine", "runtime"], local.agentcore_names) : "arn:aws:bedrock-agentcore:*:${local.acct}:${pair[0]}/${pair[1]}"]

  # The forms each type accepts: a gateway no underscore, the other two no hyphen. The boundary has
  # room for no more; the guard keeps every form.
  agentcore_workload_arns = flatten([for n in local.control_names : [
    "arn:aws:bedrock-agentcore:*:*:gateway/${n}",
    "arn:aws:bedrock-agentcore:*:*:policy-engine/${replace(n, "-", "_")}", "arn:aws:bedrock-agentcore:*:*:runtime/${replace(n, "-", "_")}",
  ]])

  # Control-plane resources whose ARN holds only an identifier.
  identified_arns = concat(
    var.control.cognito_user_pool_arns,
    var.control.cloudfront_distribution_arns,
    var.authority == "gateway" ? [] : var.gateway_distribution_arns,
    var.authority == "foundation" ? [] : var.foundation_distribution_arns,
    flatten([for id in var.control.api_gateway_ids : ["arn:aws:apigateway:*::/apis/${id}", "arn:aws:apigateway:*::/apis/${id}/*"]]),
    [for id in var.control.vpc_link_ids : "arn:aws:apigateway:*::/vpclinks/${id}"],
    [for d in var.control.dns_names : "arn:aws:apigateway:*::/domainnames/${d}*"],
    var.control.agentcore_arns,
    local.agentcore_arns,
    var.control.other_arns,
  )

  # Secrets the backend writes for a person or a workload. A build never writes them, and reads
  # only those staged for its own template.
  secret = "arn:aws:secretsmanager:*:${local.acct}:secret:"
  own_staged_secrets = var.authority != "foundation" ? [] : [
    "${local.secret}ck-secure-input/deployment/foundation-stack/*",
    "${local.secret}dockerhub-credentials-*",
  ]
  # Closed even to the build that may read its own.
  foreign_secrets = var.authority != "foundation" ? local.issued_secrets : [
    "${local.secret}ck-secure-input/secure-*",
    "${local.secret}ck-secure-input/deployment/llm-gateway/*",
    "${local.secret}llm-gateway-foundry-*",
    "${local.secret}langfuse-*-keys-*",
  ]
  issued_secrets = [
    "${local.secret}ck-secure-input/*",
    "${local.secret}llm-gateway-foundry-*",
    "${local.secret}langfuse-*-keys-*",
    "${local.secret}dockerhub-credentials-*",
  ]

  # Each edge gate has a signing key of its own (review finding L6). A build reads only the key of
  # the gate its template deploys, so it cannot sign a token that another gate accepts.
  signing_audiences = { shared = "fsi-app", gateway = "litellm-admin", foundation = "langfuse-admin", frontier = "" }
  own_signing_secrets = compact([
    local.signing_audiences[var.authority] == "" ? "" : "${local.secret}ck-edge-signing/${var.name_prefix}/${local.signing_audiences[var.authority]}-*",
    var.signing_secret_arn,
  ])
  foreign_signing_secrets = [for a in ["fsi-app", "litellm-admin", "langfuse-admin"] : "${local.secret}ck-edge-signing/*/${a}-*" if a != local.signing_audiences[var.authority]]

  own_guardrails = var.authority == "shared" ? var.own_guardrail_arns : []

  state_bucket  = trimprefix(var.state_backend_bucket_arn, "arn:aws:s3:::")
  state_objects = "${var.state_backend_bucket_arn}/*"
  access_points = "arn:aws:s3:*:*:accesspoint/*" # another name for the objects of any bucket
  control_s3    = flatten([for n in local.control_names : ["arn:aws:s3:::${n}"]])

  # --------------------------------------------------------------------------
  # Who a build may hand its own roles to. Never CloudFormation (a stack keeps its service
  # role), never Step Functions or EventBridge (they start the control plane's executions).
  # --------------------------------------------------------------------------
  pass_role_services = {
    shared = [
      "apigateway.amazonaws.com", "bedrock.amazonaws.com", "bedrock-agentcore.amazonaws.com",
      "codebuild.amazonaws.com", "ec2.amazonaws.com", "ecs-tasks.amazonaws.com",
      "lambda.amazonaws.com", "scheduler.amazonaws.com", "vpc-flow-logs.amazonaws.com",
    ]
    gateway    = ["ecs-tasks.amazonaws.com"]
    foundation = ["ecs-tasks.amazonaws.com", "edgelambda.amazonaws.com", "lambda.amazonaws.com"]
    frontier   = ["aidevops.amazonaws.com", "lambda.amazonaws.com", "securityagent.amazonaws.com"]
  }[var.authority]

  # --------------------------------------------------------------------------
  # Provisioning rights, from the resources of the supported templates
  # --------------------------------------------------------------------------
  provisioning = {
    shared = [
      "acm:*", "aoss:*", "apigateway:*", "autoscaling:*", "bedrock:*", "bedrock-agentcore:*",
      "cloudfront:*", "cloudwatch:*", "cognito-idp:*", "ec2:*", "ecr:*", "ecs:*",
      "elasticloadbalancing:*", "kms:*", "lambda:*", "logs:*", "rds:*", "route53:*",
      "scheduler:*", "wafv2:*", "xray:*",
      "cloudformation:DescribeStack*", "cloudformation:GetTemplate*", "cloudformation:List*", "cloudformation:ValidateTemplate",
      "codebuild:BatchGet*", "codebuild:List*",
      "ssm:GetParameter*", "ssm:DescribeParameters", "ssm:PutParameter", "ssm:DeleteParameter*",
      "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource", "ssm:ListTagsForResource",
      "sts:GetCallerIdentity",
    ]
    gateway = [
      "autoscaling:CreateOrUpdateTags", "cloudfront:*", "cognito-idp:*UserPoolClient", "ec2:*", "ecr:*", "ecs:*",
      "elasticache:*", "elasticloadbalancing:*", "kms:CreateGrant", "kms:Decrypt", "kms:DescribeKey", "kms:RetireGrant",
      "logs:*", "rds:*",
      "ssm:GetParameter*", "ssm:DescribeParameters", "ssm:PutParameter", "ssm:DeleteParameter*",
      "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource", "ssm:ListTagsForResource",
      "sts:GetCallerIdentity",
    ]
    foundation = [
      "autoscaling:CreateOrUpdateTags", "cloudfront:*", "cognito-idp:*UserPoolClient", "ec2:*", "ecr:*", "ecs:*",
      "elasticache:*", "elasticfilesystem:*", "elasticloadbalancing:*", "lambda:*", "logs:*", "rds:*",
      "route53:CreateHostedZone", "route53:Get*", "route53:List*", "route53:DeleteHostedZone", "route53:AssociateVPCWithHostedZone",
      "servicediscovery:*", "sts:GetCallerIdentity",
    ]
    frontier = [
      "aidevops:*", "securityagent:*",
      # Cloud Control (awscc provider) acts with the caller's own rights.
      "cloudformation:CreateResource", "cloudformation:GetResource", "cloudformation:UpdateResource",
      "cloudformation:DeleteResource", "cloudformation:ListResources", "cloudformation:CancelResourceRequest",
      "cloudformation:GetResourceRequestStatus",
      "ec2:DescribeAccountAttributes", "ec2:DescribeNetworkInterfaces", "lambda:*", "logs:*",
      "sts:GetCallerIdentity",
    ]
  }[var.authority]

  uses_data_stores = contains(["shared", "foundation"], var.authority)

  # The foundation is placed in the control plane's network by default (backend, deployments.py).
  # So its build may read that network, make its own security groups there and put interfaces in
  # its subnets, and nothing else. Every other build has a network of its own and does nothing there.
  in_control_network = var.authority == "foundation"
  control_ec2 = !local.in_control_network ? ["ec2:*"] : [
    "ec2:Modify*", "ec2:Delete*", "ec2:Replace*", "ec2:Authorize*", "ec2:Revoke*", "ec2:Update*", "ec2:Detach*",
    "ec2:Associate*", "ec2:Attach*", "ec2:Disassociate*", "ec2:CreateRoute*", "ec2:CreateTags", "ec2:CreateVpcEndpoint",
    "ec2:Terminate*", "ec2:Stop*", "ec2:Reboot*", "ec2:CreateSubnet*", "ec2:CreateFlowLogs", "ec2:RunInstances",
    "ec2:CreateInstanceConnectEndpoint", "ec2:CreateNatGateway", "ec2:CreateNetworkAcl*",
  ]

  # --------------------------------------------------------------------------
  # Networks this build may put nothing into (guard-network)
  # --------------------------------------------------------------------------
  peer_networks  = [for n in values(var.peer_networks) : n if n.authority != var.authority]
  closed_vpcs    = distinct(concat(local.peer_networks[*].vpc_id, local.in_control_network ? [] : var.control.vpc_ids))
  closed_subnets = distinct(concat(flatten(local.peer_networks[*].subnet_ids), local.in_control_network ? [] : var.control.subnet_ids))
  closed_groups  = distinct(concat(flatten(local.peer_networks[*].security_group_ids), var.control.security_group_ids))
  closed_vpc_arn = [for id in local.closed_vpcs : "arn:aws:ec2:*:*:vpc/${id}"]

  # Runs untrusted code. Until the peers' networks are listed, it places nothing in any network.
  untrusted        = var.authority == "shared"
  peers_are_listed = length(var.peer_networks) > 0
  # {service: the condition key that says where something is placed}
  subnet_keys = {
    ecs                  = "ecs:subnet"
    elasticloadbalancing = "elasticloadbalancing:Subnet"
    autoscaling          = "autoscaling:VPCZoneIdentifiers"
    bedrock-agentcore    = "bedrock-agentcore:subnets"
  }
  group_keys = {
    elasticloadbalancing = "elasticloadbalancing:SecurityGroup"
    bedrock-agentcore    = "bedrock-agentcore:securityGroups"
  }

  # Rights no supported template needs that reach past the names above: calls that act as another
  # principal or with somebody else's role, and settings of the whole account or registry.
  never = concat([
    "sts:AssumeRole*", "sts:GetFederationToken", "sts:GetSessionToken", "sts:TagSession",
    "states:*", "events:*", "pipes:*", "organizations:*", "account:*",
    "cloudformation:*ChangeSet", "cloudformation:*StackSet", "cloudformation:*StackInstances",
    "codebuild:*Webhook", "codebuild:*SourceCredentials", "codebuild:*ResourcePolicy",
    "ssm:Send*", "ssm:Start*", "ssm:CreateAssociation", "ssm:UpdateAssociation*",
    "ecs:ExecuteCommand", "ec2-instance-connect:*",
    "ecr:PutRegistry*", "ecr:DeleteRegistry*", "ecr:PutReplicationConfiguration", "ecr:*PullThroughCacheRule",
    "s3:*AccessPoint*", "s3:PutAccountPublicAccessBlock",
    "bedrock:*EnforcedGuardrailConfiguration", "bedrock:PutModelInvocationLoggingConfiguration", "bedrock:DeleteModelInvocationLoggingConfiguration",
    # Every way to turn somebody's snapshot or backup into data of one's own. A retained backup has
    # only an identifier in its ARN, so names alone do not cover it.
    "rds:Restore*", "rds:CopyDB*Snapshot", "rds:ModifyDB*SnapshotAttribute", "rds:StartExportTask",
    "ec2:CreateTrafficMirror*", "ec2:CreateSnapshot*", "rds:DeleteDB*AutomatedBackup", "rds:CreateBlueGreenDeployment", "rds:CreateGlobalCluster",
    # Ways into a network that IAM cannot limit to a subnet, or that no supported template uses. A
    # service that sends its network settings where no condition key sees them is only safe refused.
    "ecs:RunTask", "ecs:StartTask", "ecs:*TaskSet", "ecs:*ExpressGatewayService", "ecs:*CapacityProvider", "ecs:*Daemon", "ecs:*Gateway",
    "ec2:RequestSpot*", "ec2:RunScheduledInstances", "ec2:CreateFleet", "ec2:*NetworkInterfacePermission", "ec2:*VpcPeeringConnection",
    "ec2:CreateTransitGateway*", "ec2:CreateClientVpn*", "ec2:CreateVpn*", "ec2:CreateVerifiedAccess*", "ec2:CreateRouteServer*",
    "autoscaling:CreateLaunchConfiguration", "elasticloadbalancing:*Proxy*", "rds:*DBProxy*", "aoss:*VpcEndpoint",
    "lambda:*CapacityProvider", "lambda:*NetworkConnector", "lambda:*Microvm*", "lambda:*WebFunction*",
    "bedrock-agentcore:*CapacityProvider", "bedrock-agentcore:*Harness*", "bedrock-agentcore:CreateBrowser",
    # Account-wide, and IAM offers no resource to limit them to.
    "logs:*AccountPolicy", "logs:DeleteResourcePolicy",
    ],
    # Log delivery of the shared templates may need AWS to add a resource policy for the caller.
    var.authority == "shared" ? [] : ["logs:PutResourcePolicy"],
    # The gateway and foundation templates retire their own task definitions; IAM cannot tell whose.
    contains(["gateway", "foundation"], var.authority) ? [] : ["ecs:DeregisterTaskDefinition"],
    # Only templates of the shared build have instances.
    var.authority == "shared" ? [] : ["ec2:RunInstances"],
    # Private DNS and file systems belong to the foundation alone.
    var.authority == "foundation" ? [] : ["elasticfilesystem:*", "route53:CreateHostedZone", "route53:AssociateVPCWithHostedZone"],
  )

  # --------------------------------------------------------------------------
  # What a workload created by a build may do at most
  # --------------------------------------------------------------------------
  workload_common = [
    "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken",
    "ecr:GetDownloadUrlForLayer", "logs:CreateLogGroup", "logs:CreateLogStream", "logs:Describe*", "logs:PutLogEvents",
    "logs:PutRetentionPolicy", "secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue", "sts:GetCallerIdentity",
  ]
  workload_models = [
    "bedrock:ApplyGuardrail", "bedrock:Converse*", "bedrock:Get*", "bedrock:Invoke*", "bedrock:List*",
    "bedrock:Retrieve*", "bedrock:StartIngestionJob",
  ]
  workload_vpc = [
    "ec2:AssignPrivateIpAddresses", "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface",
    "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:UnassignPrivateIpAddresses",
  ]
  workload_instance = ["ec2messages:*", "ssm:UpdateInstanceInformation", "ssmmessages:*"]
  workload = {
    shared = concat(local.workload_common, local.workload_models, local.workload_vpc, local.workload_instance, [
      "aoss:APIAccessAll", "aoss:BatchGetCollection",
      "bedrock-agentcore:St*CodeInterpreterSession", "bedrock-agentcore:Get*", "bedrock-agentcore:Invoke*", "bedrock-agentcore:List*",
      "bedrock-agentcore:CreateEvent", "bedrock-agentcore:PutMemoryEvent", "bedrock-agentcore:QueryMemory", "bedrock-agentcore:RetrieveMemoryRecords",
      "cloudwatch:GetMetric*", "cloudwatch:ListMetrics",
      "dynamodb:BatchGetItem", "dynamodb:BatchWriteItem", "dynamodb:DeleteItem", "dynamodb:DescribeTable",
      "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:UpdateItem",
      "kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*",
      "lambda:InvokeFunction", "logs:FilterLogEvents", "logs:GetLogEvents", "rds-db:connect",
      "s3:DeleteObject", "s3:Get*", "s3:ListBucket", "s3:PutObject",
      "ssm:GetParameter*",
      "xray:Get*", "xray:Put*", "xray:UpdateTraceSegmentDestination",
    ])
    foundation = concat(local.workload_common, local.workload_instance, [
      "elasticfilesystem:Client*", "kms:Decrypt", "kms:GenerateDataKey",
      "s3:DeleteObject", "s3:GetObject", "s3:ListBucket", "s3:PutObject",
    ])
    gateway = concat(local.workload_common, local.workload_models, ["kms:Decrypt", "ssm:GetParameter", "ssm:GetParameters"])
    frontier = concat(local.workload_common, local.workload_investigation, [
      "aidevops:*", "execute-api:Invoke", "lambda:InvokeFunction", "lambda:InvokeFunctionUrl", "securityagent:*",
    ])
  }[var.authority]
  # Read-only calls of the managed agents. AWS's AIDevOpsAgentAccessPolicy and SecurityAudit cover
  # over a hundred services; an agent of this platform sees these. No s3:GetObject, no secrets.
  workload_investigation = [
    "apigateway:GET", "autoscaling:Describe*", "cloudformation:Describe*", "cloudformation:Get*", "cloudformation:List*",
    "cloudfront:Get*", "cloudfront:List*", "cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:LookupEvents",
    "cloudwatch:Describe*", "cloudwatch:Get*", "cloudwatch:List*", "dynamodb:Describe*", "dynamodb:List*",
    "ec2:Describe*", "ec2:Get*", "ecs:Describe*", "ecs:List*", "eks:Describe*", "eks:List*",
    "elasticloadbalancing:Describe*", "iam:Get*", "iam:List*", "kms:Describe*", "kms:List*", "lambda:Get*", "lambda:List*",
    "logs:FilterLogEvents", "logs:Get*", "logs:StartQuery", "logs:StopQuery", "rds:Describe*", "rds:List*",
    "resource-explorer-2:Get*", "resource-explorer-2:List*", "resource-explorer-2:Search", "s3:GetBucket*", "s3:ListAllMyBuckets",
    "sns:Get*", "sns:List*", "sqs:Get*", "sqs:List*", "states:Describe*", "states:List*", "tag:GetResources", "xray:BatchGet*", "xray:Get*",
  ]

  # A workload reads the secrets it was given a reference to, so only those of the control plane,
  # of the gateway and of other people's requests are closed to it.
  workload_denied = concat(
    [for pair in setproduct([
      "arn:aws:lambda:*:*:function:%s", "arn:aws:codebuild:*:*:project/%s", "arn:aws:ssm:*:*:parameter/%s",
      "arn:aws:secretsmanager:*:*:secret:%s", "arn:aws:dynamodb:*:*:table/%s", "arn:aws:s3:::%s",
      "arn:aws:logs:*:*:log-group:*%s", "arn:aws:ecr:*:*:repository/%s",
    ], local.control_names) : format(pair[0], pair[1])],
    var.authority == "frontier" ? [for n in local.control_names : "arn:aws:cloudformation:*:*:stack/${n}"] : [],
    [var.state_backend_bucket_arn, "${var.state_backend_bucket_arn}/*", var.lock_table_arn, local.access_points, "arn:aws:s3:::fsi-*", "arn:aws:s3:::cdk-*"],
    var.control.agentcore_arns,
    local.agentcore_workload_arns,
    var.control.cognito_user_pool_arns,
    flatten([for id in var.control.api_gateway_ids : ["arn:aws:execute-api:*:*:${id}/*", "arn:aws:apigateway:*::/apis/${id}*"]]),
    var.authority == "gateway" ? [] : [
      "arn:aws:secretsmanager:*:*:secret:*-litellm-*",
      "arn:aws:ssm:*:*:parameter/*/litellm/*",
      "arn:aws:logs:*:*:log-group:*-litellm-*",
    ],
    var.authority == "foundation" ? [] : concat(["${local.secret}dockerhub-credentials-*"], [for pair in setproduct([
      "arn:aws:secretsmanager:*:*:secret:%s", "arn:aws:logs:*:*:log-group:*%s", "arn:aws:lambda:*:*:function:%s", "arn:aws:s3:::%s",
    ], ["fdn-*", "foundation-langfuse*"]) : format(pair[0], pair[1])]),
    ["${local.secret}ck-edge-signing/*"],
    # Only a workload of the shared build is issued a gateway key.
    var.authority == "shared" ? [] : ["${local.secret}llm-gateway-foundry-*"],
  )
  workload_staged = {
    shared     = []
    frontier   = []
    gateway    = ["${local.secret}ck-secure-input/deployment/llm-gateway/*"]
    foundation = ["${local.secret}ck-secure-input/deployment/foundation-stack/*"]
  }[var.authority]

  # --------------------------------------------------------------------------
  # Policy documents
  # --------------------------------------------------------------------------
  allow_provisioning = {
    Version = "2012-10-17"
    Statement = concat(
      [
        { Sid = "Provision", Effect = "Allow", Action = local.provisioning, Resource = "*" },
        {
          Sid      = "OwnLogs"
          Effect   = "Allow"
          Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
          Resource = ["${var.log_group_arn}:*"]
        },
        {
          Sid      = "ReadBundles"
          Effect   = "Allow"
          Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketLocation"]
          Resource = compact([var.project_archives_bucket_arn, "${var.project_archives_bucket_arn}/*", "arn:aws:s3:::fsi-*", var.buildspec_object_arn])
        },
        {
          Sid      = "StateObjects"
          Effect   = "Allow"
          Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
          Resource = var.authority == "shared" ? [local.state_objects] : ["${var.state_backend_bucket_arn}/${local.own_state}/*"]
        },
        {
          Sid      = "StateBucket"
          Effect   = "Allow"
          Action   = ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetBucketVersioning"]
          Resource = [var.state_backend_bucket_arn]
        },
        {
          Sid      = "StateLock"
          Effect   = "Allow"
          Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]
          Resource = [var.lock_table_arn]
        },
      ],
      [for s in [
        {
          Sid         = "Secrets"
          Effect      = "Allow"
          Action      = "secretsmanager:*"
          NotResource = local.issued_secrets
        },
      ] : s if var.authority != "frontier"],
      [for s in [
        {
          Sid      = "OwnStagedInputs"
          Effect   = "Allow"
          Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
          Resource = local.own_staged_secrets
        },
      ] : s if length(local.own_staged_secrets) > 0],
      # NotResource, so a control bucket or table added later is out of reach without an edit here.
      # The access point form of an S3 ARN is excluded too: it names the same objects.
      [for s in [
        {
          Sid    = "Buckets"
          Effect = "Allow"
          Action = [
            "s3:CreateBucket", "s3:DeleteBucket", "s3:Get*", "s3:List*", "s3:PutBucket*", "s3:DeleteBucket*",
            "s3:PutObject*", "s3:DeleteObject*", "s3:AbortMultipartUpload",
            "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration", "s3:PutAccelerateConfiguration",
          ]
          NotResource = concat(local.control_s3, [local.access_points, "arn:aws:s3:::fsi-*", "arn:aws:s3:::cdk-*", "arn:aws:s3:::cf-templates-*", var.state_backend_bucket_arn, local.state_objects])
        },
      ] : s if local.uses_data_stores],
      [for s in [
        {
          Sid         = "Tables"
          Effect      = "Allow"
          Action      = ["dynamodb:*"]
          NotResource = concat([for n in local.control_names : "arn:aws:dynamodb:*:${local.acct}:table/${n}"], [var.lock_table_arn, "${var.lock_table_arn}/*"])
        },
        {
          # The Foundry runtime is one stack that only creates an AgentCore runtime.
          Sid      = "RuntimeStack"
          Effect   = "Allow"
          Action   = ["cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DeleteStack", "cloudformation:SetStackPolicy", "cloudformation:UpdateTerminationProtection"]
          Resource = "arn:aws:cloudformation:*:${local.acct}:stack/ava-*-agentcore-runtime-*/*"
        },
        {
          Sid      = "WikiGenerator"
          Effect   = "Allow"
          Action   = ["codebuild:CreateProject", "codebuild:UpdateProject", "codebuild:DeleteProject", "codebuild:StartBuild"]
          Resource = "arn:aws:codebuild:*:${local.acct}:project/*-wiki-generator"
        },
        {
          Sid      = "ReadSource"
          Effect   = "Allow"
          Action   = ["codecommit:GetBranch", "codecommit:GetCommit", "codecommit:GetRepository", "codecommit:GitPull"]
          Resource = "arn:aws:codecommit:*:${local.acct}:*"
        },
      ] : s if var.authority == "shared"],
    )
  }

  own_iam = [
    "${local.iam}:role${local.iam_path}*",
    "${local.iam}:policy${local.iam_path}*",
    "${local.iam}:instance-profile${local.iam_path}*",
  ]

  allow_iam = {
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid      = "ReadIam"
          Effect   = "Allow"
          Action   = ["iam:Get*", "iam:List*"]
          Resource = "*"
        },
        {
          # The boundary is required on every call that gives a role rights, not only on creation.
          Sid      = "RolesWithTheBoundary"
          Effect   = "Allow"
          Action   = ["iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:DetachRolePolicy", "iam:DeleteRolePolicy"]
          Resource = "${local.iam}:role${local.iam_path}*"
          Condition = {
            StringEquals = { "iam:PermissionsBoundary" = local.boundary_arn }
          }
        },
        {
          Sid    = "OwnIamObjects"
          Effect = "Allow"
          Action = [
            "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateRoleDescription", "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole",
            "iam:CreatePolicy", "iam:DeletePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
            "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
            "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile", "iam:AddRoleToInstanceProfile",
            "iam:RemoveRoleFromInstanceProfile", "iam:TagInstanceProfile", "iam:UntagInstanceProfile",
          ]
          Resource = local.own_iam
        },
        {
          Sid      = "PassOwnRoles"
          Effect   = "Allow"
          Action   = "iam:PassRole"
          Resource = "${local.iam}:role${local.iam_path}*"
          Condition = {
            StringEquals = { "iam:PassedToService" = local.pass_role_services }
          }
        },
        {
          Sid      = "ServiceLinkedRoles"
          Effect   = "Allow"
          Action   = "iam:CreateServiceLinkedRole"
          Resource = "${local.iam}:role/aws-service-role/*"
        },
      ],
      length(var.legacy_iam_arns) == 0 ? [] : [
        {
          # Older deployments: taking them apart lowers privilege, so only that is possible.
          Sid    = "RemoveLegacyIam"
          Effect = "Allow"
          Action = [
            "iam:DeleteRole", "iam:DetachRolePolicy", "iam:DeleteRolePolicy", "iam:DeletePolicy", "iam:DeletePolicyVersion",
            "iam:DeleteInstanceProfile", "iam:RemoveRoleFromInstanceProfile",
          ]
          Resource = var.legacy_iam_arns
        },
      ],
    )
  }

  guard_names = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ControlPlane"
        Effect   = "Deny"
        Action   = "*"
        Resource = [for pair in setproduct(local.named_arns, local.control_names) : format(pair[0], pair[1])]
      },
    ]
  }

  guard_control = {
    Version = "2012-10-17"
    Statement = [
      {
        # A key's ARN is an identifier; its alias carries the name, and the alias is protected above.
        Sid       = "ControlKeys"
        Effect    = "Deny"
        Action    = "kms:*"
        Resource  = "*"
        Condition = { "ForAnyValue:StringLike" = { "kms:ResourceAliases" = [for n in local.control_names : "alias/${n}"] } }
      },
      {
        # Feeding a control function from the build's own stream runs it without lambda:InvokeFunction.
        Sid       = "ControlFunctionSources"
        Effect    = "Deny"
        Action    = "lambda:*EventSourceMapping"
        Resource  = "*"
        Condition = { ArnLike = { "lambda:FunctionArn" = [for n in local.control_names : "arn:aws:lambda:*:${local.acct}:function:${n}"] } }
      },
      {
        Sid       = "ControlCluster"
        Effect    = "Deny"
        Action    = "ecs:*Task"
        Resource  = "*"
        Condition = { ArnLike = { "ecs:cluster" = [for n in local.control_names : "arn:aws:ecs:*:${local.acct}:cluster/${n}"] } }
      },
      {
        # For a control plane deployed by CloudFormation, whose generated names may lose the prefix.
        # Nobody can write or remove an "aws:" tag. Reading secrets is decided by the next statement.
        Sid       = "ControlStacks"
        Effect    = "Deny"
        NotAction = "secretsmanager:GetSecretValue"
        Resource  = "*"
        Condition = { StringLike = { "aws:ResourceTag/aws:cloudformation:stack-name" = local.control_names } }
      },
      merge(
        {
          # Of the secrets in those stacks, only this build's signing key: CodeBuild puts it into the
          # build's environment with this role. The database password is in the same stack.
          Sid       = "ControlStackSecrets"
          Effect    = "Deny"
          Action    = "secretsmanager:GetSecretValue"
          Condition = { StringLike = { "aws:ResourceTag/aws:cloudformation:stack-name" = local.control_names } }
        },
        { for k, v in { NotResource = local.own_signing_secrets, Resource = length(local.own_signing_secrets) == 0 ? ["*"] : [] } : k => v if length(v) > 0 },
      ),
      { Sid = "AccessPoints", Effect = "Deny", Action = "s3:*", Resource = local.access_points },
      {
        # Everything but the calls Terraform's own state needs.
        Sid    = "ControlBuckets"
        Effect = "Deny"
        NotAction = [
          "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
          "s3:GetBucketLocation", "s3:GetBucketVersioning",
        ]
        Resource = concat(local.control_s3, [var.state_backend_bucket_arn, local.state_objects])
      },
      {
        Sid       = "ControlTables"
        Effect    = "Deny"
        NotAction = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource  = concat([for n in local.control_names : "arn:aws:dynamodb:*:${local.acct}:table/${n}"], [var.lock_table_arn])
      },
      {
        # Of those calls, only for Terraform lock rows. Their key is "<state bucket>/<state key>";
        # a deployment, approval or lease row has another key. One such key among others is enough
        # to refuse the call, and so is no key at all (next statement).
        Sid      = "ControlRows"
        Effect   = "Deny"
        Action   = "dynamodb:*"
        Resource = concat([for n in local.control_names : "arn:aws:dynamodb:*:${local.acct}:table/${n}"], [var.lock_table_arn])
        Condition = {
          "ForAnyValue:StringNotLike" = { "dynamodb:LeadingKeys" = [var.authority == "shared" ? "${local.state_bucket}/*" : "${local.state_bucket}/${local.own_state}/*"] }
        }
      },
      {
        Sid       = "ControlRowsWithoutAKey"
        Effect    = "Deny"
        Action    = "dynamodb:*"
        Resource  = concat([for n in local.control_names : "arn:aws:dynamodb:*:${local.acct}:table/${n}"], [var.lock_table_arn])
        Condition = { Null = { "dynamodb:LeadingKeys" = "true" } }
      },
      {
        # What a build verifies and runs is never written by a build.
        Sid    = "BuildInputs"
        Effect = "Deny"
        Action = ["s3:PutObject*", "s3:DeleteObject*", "s3:RestoreObject", "s3:ReplicateObject"]
        Resource = compact([
          "arn:aws:s3:::${var.name_prefix}-buildspec/*", var.buildspec_object_arn, "${var.project_archives_bucket_arn}/*",
          "arn:aws:s3:::${var.name_prefix}-frontend/*", "arn:aws:s3:::${var.name_prefix}-deployments/*", "arn:aws:s3:::fsi-*/*", "arn:aws:s3:::cdk-*/*",
        ])
      },
      {
        Sid       = "ControlLogs"
        Effect    = "Deny"
        NotAction = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource  = [for n in local.control_names : "arn:aws:logs:*:${local.acct}:log-group:*${n}"]
      },
      {
        # The control plane's own services report through these. The "stopped" alarm of the
        # gateway key cleanup counts sweeps from its log: a build writes neither line nor metric.
        Sid      = "ControlServiceLogs"
        Effect   = "Deny"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [for n in local.control_names : "arn:aws:logs:*:${local.acct}:log-group:/ecs/${n}"]
      },
      {
        Sid       = "ControlMetrics"
        Effect    = "Deny"
        Action    = "cloudwatch:PutMetricData"
        Resource  = "*"
        Condition = { StringLike = { "cloudwatch:namespace" = local.control_names } }
      },
    ]
  }

  guard_identified = {
    Version = "2012-10-17"
    Statement = concat(
      [
        { Sid = "ControlIdentifiers", Effect = "Deny", Action = "*", Resource = local.identified_arns },
        {
          # Released and cached images: read, never written.
          Sid    = "ReleasedImages"
          Effect = "Deny"
          NotAction = [
            "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:DescribeImages", "ecr:DescribeRepositories",
            "ecr:GetDownloadUrlForLayer", "ecr:ListImages",
          ]
          Resource = [
            "arn:aws:ecr:*:${local.acct}:repository/${var.control.release_repository}",
            "arn:aws:ecr:*:${local.acct}:repository/cached/*",
          ]
        },
        { Sid = "IssuedSecrets", Effect = "Deny", Action = "secretsmanager:*", Resource = concat(local.foreign_secrets, local.foreign_signing_secrets) },
        {
          # EC2 ARNs hold no name. Changing the tag is denied with everything else, so it cannot
          # be removed first; adding it to a build's own resource only locks the build out.
          Sid       = "ControlNetwork"
          Effect    = "Deny"
          Action    = local.control_ec2
          Resource  = "*"
          Condition = { StringLike = { "aws:ResourceTag/Name" = local.control_names } }
        },
        merge(
          {
            # A guardrail's ARN holds only an identifier, and the LLM gateway's is one of them. So a
            # build may create one, but change or delete only those listed as its own.
            Sid    = "Guardrails"
            Effect = "Deny"
            Action = ["bedrock:UpdateGuardrail", "bedrock:DeleteGuardrail"]
          },
          { for k, v in { NotResource = local.own_guardrails, Resource = length(local.own_guardrails) == 0 ? ["*"] : [] } : k => v if length(v) > 0 },
        ),
      ],
      [for s in [
        {
          # Being a member of a security group is what its peers trust.
          Sid       = "ControlGroups"
          Effect    = "Deny"
          Action    = "ec2:CreateNetworkInterface"
          Resource  = "arn:aws:ec2:*:*:security-group/*"
          Condition = { StringLike = { "aws:ResourceTag/Name" = local.control_names } }
        },
      ] : s if local.in_control_network],
      [for s in [
        {
          Sid       = "OwnStagedReadOnly"
          Effect    = "Deny"
          NotAction = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
          Resource  = concat(local.own_staged_secrets, local.own_signing_secrets)
        },
      ] : s if length(concat(local.own_staged_secrets, local.own_signing_secrets)) > 0],
      [for s in [
        {
          Sid      = "ControlDns"
          Effect   = "Deny"
          Action   = "route53:ChangeResourceRecordSets"
          Resource = "*"
          Condition = {
            "ForAnyValue:StringLike" = {
              "route53:ChangeResourceRecordSetsNormalizedRecordNames" = flatten([for d in var.control.dns_names : [d, "*.${d}"]])
            }
          }
        },
      ] : s if length(var.control.dns_names) > 0],
      [for s in [
        {
          # A private zone tied to the control network would answer its name lookups. A foundation
          # placed there has one, for its own names, so its build is trusted with that.
          Sid       = "ControlResolver"
          Effect    = "Deny"
          Action    = ["route53:AssociateVPCWithHostedZone", "route53:CreateHostedZone"]
          Resource  = "*"
          Condition = { "ForAnyValue:StringLike" = { "route53:VPCs" = [for id in var.control.vpc_ids : "VPCId=${id},*"] } }
        },
      ] : s if length(var.control.vpc_ids) > 0 && !local.in_control_network],
    )
  }

  # The gateway and the foundation hold what other builds and workloads trust.
  guard_peers = {
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid    = "OtherBuilds"
          Effect = "Deny"
          Action = "*"
          Resource = concat(
            [for pair in setproduct(local.peer_arns, local.peer_names) : format(pair[0], pair[1])],
            var.authority == "gateway" ? [] : ["arn:aws:ssm:*:*:parameter/*/litellm/*"],
            [for p in local.peers : "${var.state_backend_bucket_arn}/${p}/*"],
          )
        },
        {
          Sid      = "OtherBuildsLocks"
          Effect   = "Deny"
          Action   = "dynamodb:*"
          Resource = var.lock_table_arn
          Condition = {
            "ForAnyValue:StringLike" = {
              "dynamodb:LeadingKeys" = [for p in local.peers : "${local.state_bucket}/${p}/*"]
            }
          }
        },
      ],
      [
        # Of every service: a distribution or a subnet of a peer is then closed before anybody lists it.
        { Sid = "OtherBuildsTagged", Effect = "Deny", Action = "*", Resource = "*", Condition = { StringEquals = { "aws:ResourceTag/Module" = local.peer_modules } } },
      ],
      [for names in [local.peer_network_names] :
        { Sid = "OtherNetworksNamed", Effect = "Deny", Action = "ec2:*", Resource = "*", Condition = { StringLike = { "aws:ResourceTag/Name" = names } } }
      if length(names) > 0],
      [for s in [
        {
          Sid       = "FoundationDns"
          Effect    = "Deny"
          Action    = "route53:ChangeResourceRecordSets"
          Resource  = "*"
          Condition = { "ForAnyValue:StringLike" = { "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["*fdn-*.local", "*foundation-*.local"] } }
        },
      ] : s if var.authority != "foundation"],
    )
  }

  # Where a build may not put anything, by identifier. The rules by tag (guard-peers,
  # guard-identified) need no list, but only EC2 sends the tags of a subnet: the other services send
  # its id. EC2 is repeated here for what has no tag: a default group, or an older gateway's network.
  guard_network = {
    Version = "2012-10-17"
    Statement = concat(
      [for arns in [local.closed_vpc_arn] : { Sid = "ClosedVpcs", Effect = "Deny", Action = "ec2:*", Resource = arns } if length(arns) > 0],
      [for arns in [local.closed_vpc_arn] : { Sid = "InClosedVpcs", Effect = "Deny", Action = "ec2:*", Resource = "*", Condition = { ArnLike = { "ec2:Vpc" = arns } } } if length(arns) > 0],
      [for service, key in local.subnet_keys :
        { Effect = "Deny", Action = "${service}:*", Resource = "*", Condition = { "ForAnyValue:StringEquals" = { (key) = local.closed_subnets } } }
      if length(local.closed_subnets) > 0],
      [for service, key in local.group_keys :
        { Effect = "Deny", Action = "${service}:*", Resource = "*", Condition = { "ForAnyValue:StringEquals" = { (key) = local.closed_groups } } }
      if length(local.closed_groups) > 0],
      # Only templates of the shared build have functions inside a network.
      [for by in [
        { listed = true, condition = { StringEquals = { "lambda:VpcIds" = local.closed_vpcs } } },
        { listed = false, condition = { Null = { "lambda:VpcIds" = "false" } } },
        ] : { Effect = "Deny", Action = "lambda:*", Resource = "*", Condition = by.condition }
      if by.listed == (local.untrusted && local.peers_are_listed)],
      [
        # An API Gateway VPC link: no condition key, and no supported template has one.
        { Effect = "Deny", Action = "apigateway:*", Resource = ["arn:aws:apigateway:*::/vpclinks", "arn:aws:apigateway:*::/vpclinks/*"] },
      ],
      # A request that does not say where it goes, for example a load balancer given by subnet mappings.
      [for action, key in { "ecs:CreateService" = "ecs:subnet", "elasticloadbalancing:CreateLoadBalancer" = "elasticloadbalancing:Subnet", "autoscaling:CreateAutoScalingGroup" = "autoscaling:VPCZoneIdentifiers" } :
        { Effect = "Deny", Action = action, Resource = "*", Condition = { Null = { (key) = "true" } } }
      if local.untrusted],
      # An empty list must not read as "there is no peer". Taking something down stays possible.
      [for s in [
        {
          Sid      = "PeersNotListed"
          Effect   = "Deny"
          Action   = ["ecs:CreateService", "elasticloadbalancing:CreateLoadBalancer", "autoscaling:CreateAutoScalingGroup", "ec2:RunInstances", "ec2:Create*", "ec2:Authorize*", "ec2:Modify*", "elasticloadbalancing:Set*"]
          Resource = "*"
        },
        { Effect = "Deny", Action = "ecs:*", Resource = "*", Condition = { Null = { "ecs:subnet" = "false" } } },
        { Effect = "Deny", Action = "elasticloadbalancing:*", Resource = "*", Condition = { Null = { "elasticloadbalancing:Subnet" = "false" } } },
        { Effect = "Deny", Action = "autoscaling:*", Resource = "*", Condition = { Null = { "autoscaling:VPCZoneIdentifiers" = "false" } } },
        { Effect = "Deny", Action = "bedrock-agentcore:*", Resource = "*", Condition = { Null = { "bedrock-agentcore:subnets" = "false" } } },
      ] : s if local.untrusted && !local.peers_are_listed],
    )
  }

  # Gateways and foundations made before they had a build of their own left state, a checksum row
  # and outputs at the shared build's keys (review finding B1). Whoever writes there chooses what an
  # administrator moves; whoever reads there has the gateway's secrets. Closed to every build.
  guard_old_state = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "OldState"
        Effect   = "Deny"
        Action   = "s3:*"
        Resource = flatten([for id in var.isolated_deployment_ids : ["${var.state_backend_bucket_arn}/deployments/${id}/*", "${var.state_backend_bucket_arn}/${id}/*"]])
      },
      {
        Sid       = "OldStateRows"
        Effect    = "Deny"
        Action    = "dynamodb:*"
        Resource  = var.lock_table_arn
        Condition = { "ForAnyValue:StringLike" = { "dynamodb:LeadingKeys" = [for id in var.isolated_deployment_ids : "${local.state_bucket}/deployments/${id}/*"] } }
      },
    ]
  }

  guard_escalation = {
    Version = "2012-10-17"
    Statement = [
      { Sid = "Never", Effect = "Deny", Action = local.never, Resource = "*" },
      {
        # Every IAM change outside this build's own path, including its own role and boundary.
        Sid    = "ForeignIam"
        Effect = "Deny"
        Action = [
          "iam:Add*", "iam:Attach*", "iam:Change*", "iam:Create*", "iam:Deactivate*", "iam:Delete*", "iam:Detach*", "iam:Enable*",
          "iam:Pass*", "iam:Put*", "iam:Remove*", "iam:Reset*", "iam:Resync*", "iam:Set*", "iam:Tag*", "iam:Untag*", "iam:Update*", "iam:Upload*",
        ]
        NotResource = concat(local.own_iam, ["${local.iam}:role/aws-service-role/*"], var.legacy_iam_arns)
      },
      {
        # Also when the role was made some other way without the boundary: the key is then absent,
        # and StringNotEquals matches an absent key.
        Sid       = "RolesWithoutTheBoundary"
        Effect    = "Deny"
        Action    = ["iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy"]
        Resource  = "*"
        Condition = { StringNotEquals = { "iam:PermissionsBoundary" = local.boundary_arn } }
      },
      {
        Sid      = "BoundaryIsFinal"
        Effect   = "Deny"
        Action   = ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary", "iam:DeleteUserPermissionsBoundary"]
        Resource = "*"
      },
      {
        Sid       = "PassRoleServices"
        Effect    = "Deny"
        Action    = "iam:PassRole"
        Resource  = "*"
        Condition = { StringNotEquals = { "iam:PassedToService" = local.pass_role_services } }
      },
      {
        # A stack with a service role acts with that role, whoever updates it.
        Sid       = "StacksWithARole"
        Effect    = "Deny"
        Action    = "cloudformation:*"
        Resource  = "*"
        Condition = { Null = { "cloudformation:RoleArn" = "false" } }
      },
    ]
  }

  boundary_document = {
    Version = "2012-10-17"
    Statement = concat(
      [
        { Effect = "Allow", Action = local.workload, Resource = "*" },
        # Apart from the rest: no workload may report as a gateway key cleanup.
        { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringNotLike = { "cloudwatch:namespace" = "*-key-cleanup" } } },
        { Effect = "Deny", Action = "*", Resource = local.workload_denied },
        { Effect = "Deny", Action = "*", Resource = "*", Condition = { StringLike = { "aws:ResourceTag/aws:cloudformation:stack-name" = local.control_names } } },
      ],
      [for s in [
        # Lambda makes a function's network interfaces with the function's own role.
        { Effect = "Deny", Action = "ec2:*", Resource = "*", Condition = { StringLike = { "aws:ResourceTag/Name" = concat(local.control_names, local.peer_network_names) } } },
        { Effect = "Deny", Action = "ec2:*", Resource = "*", Condition = { StringEquals = { "aws:ResourceTag/Module" = local.peer_modules } } },
        { Effect = "Deny", Action = "ec2:*", Resource = "*", Condition = { ArnLike = { "ec2:Vpc" = local.closed_vpc_arn } } },
      ] : s if contains(local.workload, "ec2:CreateNetworkInterface")],
      [for s in [
        { Effect = "Deny", Action = "ec2:CreateNetworkInterface", Resource = "*" },
      ] : s if local.untrusted && !local.peers_are_listed],
      [
        {
          Sid      = "StagedInputs"
          Effect   = "Deny"
          Action   = "secretsmanager:*"
          Resource = length(local.workload_staged) == 0 ? ["${local.secret}ck-secure-input/*"] : [for t in ["secure-*", "deployment/${var.authority == "gateway" ? "foundation-stack" : "llm-gateway"}/*"] : "${local.secret}ck-secure-input/${t}"]
        },
      ],
      [for s in [
        { Sid = "OwnApis", Effect = "Allow", Action = "iam:CreateServiceLinkedRole", Resource = "${local.iam}:role/aws-service-role/resource-explorer-2.amazonaws.com/*" },
      ] : s if var.authority == "frontier"],
      [for s in [
        { Sid = "WikiGenerator", Effect = "Allow", Action = "codebuild:StartBuild", Resource = "arn:aws:codebuild:*:${local.acct}:project/*-wiki-generator" },
      ] : s if var.authority == "shared"],
    )
  }

  identity_documents = merge({
    allow-provisioning = jsonencode(local.allow_provisioning)
    allow-iam          = jsonencode(local.allow_iam)
    guard-names        = jsonencode(local.guard_names)
    guard-peers        = jsonencode(local.guard_peers)
    guard-control      = jsonencode(local.guard_control)
    guard-identified   = jsonencode(local.guard_identified)
    guard-network      = jsonencode(local.guard_network)
    guard-escalation   = jsonencode(local.guard_escalation)
    }, length(var.isolated_deployment_ids) == 0 ? {} : {
    guard-old-state = jsonencode(local.guard_old_state)
  })
}

resource "aws_iam_policy" "boundary" {
  name        = local.boundary_name
  description = "Most that a role created by a ${var.authority} build can ever do"
  policy      = jsonencode(local.boundary_document)
  tags        = var.tags

  lifecycle {
    precondition {
      condition     = length(jsonencode(local.boundary_document)) <= 6144
      error_message = "The ${var.authority} boundary is over IAM's size limit. Use fewer or shorter extra_protected_name_prefixes."
    }
  }
}

resource "aws_iam_policy" "identity" {
  for_each = local.identity_documents

  name        = "${var.name_prefix}-build-${var.authority}-${each.key}"
  description = "Template build (${var.authority}): ${each.key}"
  policy      = each.value
  tags        = var.tags

  lifecycle {
    precondition {
      condition     = length(each.value) <= 6144
      error_message = "${each.key} of the ${var.authority} build is over IAM's size limit. Use fewer or shorter extra_protected_name_prefixes, or list fewer legacy_iam_arns or peer_networks."
    }
    precondition {
      condition     = alltrue([for ids in [var.control.vpc_ids, var.control.subnet_ids, var.control.security_group_ids] : length(ids) > 0])
      error_message = "List the control plane's network in control.vpc_ids, control.subnet_ids and control.security_group_ids: without them a build could put its own workloads into it."
    }
  }
}

# The guard goes on first and comes off last, so the role is never without it.
resource "aws_iam_role_policy_attachment" "guard" {
  for_each = { for k, v in aws_iam_policy.identity : k => v.arn if startswith(k, "guard-") }

  role       = var.role_name
  policy_arn = each.value
}

resource "aws_iam_role_policy_attachment" "allow" {
  for_each = { for k, v in aws_iam_policy.identity : k => v.arn if startswith(k, "allow-") }

  role       = var.role_name
  policy_arn = each.value

  depends_on = [aws_iam_role_policy_attachment.guard, aws_iam_policy.boundary]
}
