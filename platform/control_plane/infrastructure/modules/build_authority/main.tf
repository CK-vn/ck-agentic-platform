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
# one tag condition (EC2, whose ARNs hold no name) also denies changing the tag it relies on.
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

  # Services whose ARNs carry the resource name. %s is the name pattern. The resource type is
  # always written out: IAM does not honour a wildcard there, so "*/%s" would protect nothing.
  # States and EventBridge are missing because `never` denies both services outright.
  named_arns = [
    "arn:aws:codebuild:*:${local.acct}:project/%s",
    "arn:aws:codebuild:*:${local.acct}:build/%s",
    "arn:aws:lambda:*:${local.acct}:function:%s",
    "arn:aws:lambda:*:${local.acct}:layer:%s",
    "arn:aws:ecs:*:${local.acct}:cluster/%s",
    "arn:aws:ecs:*:${local.acct}:service/%s",
    "arn:aws:ecs:*:${local.acct}:task/%s",
    "arn:aws:ecs:*:${local.acct}:task-definition/%s",
    "arn:aws:ecr:*:${local.acct}:repository/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:loadbalancer/*/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:listener/*/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:listener-rule/*/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:targetgroup/%s",
    "arn:aws:wafv2:*:${local.acct}:global/*/%s",
    "arn:aws:wafv2:*:${local.acct}:regional/*/%s",
    "arn:aws:secretsmanager:*:${local.acct}:secret:%s",
    "arn:aws:ssm:*:${local.acct}:parameter/%s",
    "arn:aws:cloudformation:*:${local.acct}:stack/%s",
    "arn:aws:scheduler:*:${local.acct}:schedule/*/%s",
    "arn:aws:sqs:*:${local.acct}:%s",
    "arn:aws:rds:*:${local.acct}:db:%s",
    "arn:aws:elasticache:*:${local.acct}:replicationgroup:%s",
    "arn:aws:kms:*:${local.acct}:alias/%s",
    "arn:aws:cloudwatch:*:${local.acct}:alarm:%s",
    "arn:aws:cloudfront::${local.acct}:function/%s",
  ]
  peer_arns = [
    "arn:aws:lambda:*:${local.acct}:function:%s",
    "arn:aws:ecs:*:${local.acct}:cluster/%s",
    "arn:aws:ecs:*:${local.acct}:service/%s",
    "arn:aws:ecs:*:${local.acct}:task/%s",
    "arn:aws:ecs:*:${local.acct}:task-definition/%s",
    "arn:aws:ecr:*:${local.acct}:repository/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:loadbalancer/*/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:listener/*/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:listener-rule/*/%s",
    "arn:aws:elasticloadbalancing:*:${local.acct}:targetgroup/%s",
    "arn:aws:secretsmanager:*:${local.acct}:secret:%s",
    "arn:aws:rds:*:${local.acct}:cluster:%s",
    "arn:aws:rds:*:${local.acct}:db:%s",
    "arn:aws:rds:*:${local.acct}:cluster-snapshot:%s",
    "arn:aws:rds:*:${local.acct}:snapshot:%s",
    "arn:aws:elasticache:*:${local.acct}:replicationgroup:%s",
    "arn:aws:logs:*:${local.acct}:log-group:%s",
    "arn:aws:cloudfront::${local.acct}:function/%s",
    "arn:aws:s3:::%s",
  ]

  # AgentCore accepts no hyphen in some names, so the module writes them with underscores.
  agentcore_names = flatten([for n in local.control_names : [n, replace(n, "-", "_")]])
  agentcore_arns  = [for pair in setproduct(["gateway", "policy-engine", "runtime"], local.agentcore_names) : "arn:aws:bedrock-agentcore:*:${local.acct}:${pair[0]}/${pair[1]}"]

  # Control-plane resources whose ARN holds only an identifier.
  identified_arns = concat(
    var.control.cognito_user_pool_arns,
    var.control.cloudfront_distribution_arns,
    var.authority == "gateway" ? [] : var.gateway_distribution_arns,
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

  ec2_changes = [
    "ec2:Modify*", "ec2:Delete*", "ec2:Replace*", "ec2:Authorize*", "ec2:Revoke*", "ec2:Update*", "ec2:Detach*",
    "ec2:Associate*", "ec2:Attach*", "ec2:Disassociate*", "ec2:CreateRoute", "ec2:CreateTags", "ec2:CreateVpcEndpoint", "ec2:CreateVpcPeeringConnection", "ec2:Terminate*", "ec2:Stop*", "ec2:Reboot*",
  ]

  # Rights no supported template needs that reach past the names above: calls that act as another
  # principal or with somebody else's role, and settings of the whole account or registry.
  never = [
    "sts:AssumeRole*", "sts:GetFederationToken", "sts:GetSessionToken", "sts:TagSession",
    "states:*", "events:*", "pipes:*", "organizations:*", "account:*",
    "cloudformation:*ChangeSet", "cloudformation:*StackSet", "cloudformation:*StackInstances",
    "codebuild:*Webhook", "codebuild:*SourceCredentials", "codebuild:*ResourcePolicy",
    "ssm:Send*", "ssm:Start*", "ssm:CreateAssociation", "ssm:UpdateAssociation*",
    "ecs:ExecuteCommand", "ec2-instance-connect:*",
    "ecr:PutRegistry*", "ecr:DeleteRegistry*", "ecr:PutReplicationConfiguration", "ecr:*PullThroughCacheRule",
    "s3:*AccessPoint*", "s3:PutAccountPublicAccessBlock",
    "bedrock:*EnforcedGuardrailConfiguration", "bedrock:PutModelInvocationLoggingConfiguration", "bedrock:DeleteModelInvocationLoggingConfiguration",
  ]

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
      "bedrock-agentcore:*CodeInterpreter*", "bedrock-agentcore:Get*", "bedrock-agentcore:Invoke*", "bedrock-agentcore:List*",
      "bedrock-agentcore:CreateEvent", "bedrock-agentcore:PutMemoryEvent", "bedrock-agentcore:QueryMemory", "bedrock-agentcore:RetrieveMemoryRecords",
      "cloudwatch:GetMetric*", "cloudwatch:ListMetrics",
      "dynamodb:BatchGetItem", "dynamodb:BatchWriteItem", "dynamodb:DeleteItem", "dynamodb:DescribeTable",
      "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:UpdateItem",
      "kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*",
      "lambda:InvokeFunction", "logs:FilterLogEvents", "logs:GetLogEvents", "rds-db:connect",
      "s3:DeleteObject", "s3:Get*", "s3:ListBucket", "s3:PutObject",
      "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
      "xray:Get*", "xray:Put*", "xray:UpdateTraceSegmentDestination",
    ])
    foundation = concat(local.workload_common, local.workload_vpc, local.workload_instance, [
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
      "arn:aws:lambda:*:${local.acct}:function:%s", "arn:aws:codebuild:*:${local.acct}:project/%s", "arn:aws:ssm:*:${local.acct}:parameter/%s",
      "arn:aws:secretsmanager:*:${local.acct}:secret:%s", "arn:aws:dynamodb:*:${local.acct}:table/%s", "arn:aws:s3:::%s",
      "arn:aws:logs:*:${local.acct}:log-group:*%s", "arn:aws:ecr:*:${local.acct}:repository/%s", "arn:aws:cloudformation:*:${local.acct}:stack/%s",
    ], local.control_names) : format(pair[0], pair[1])],
    [var.state_backend_bucket_arn, "${var.state_backend_bucket_arn}/*", var.lock_table_arn, local.access_points, "arn:aws:s3:::fsi-*", "arn:aws:s3:::cdk-*"],
    var.control.agentcore_arns,
    local.agentcore_arns,
    var.control.cognito_user_pool_arns,
    flatten([for id in var.control.api_gateway_ids : ["arn:aws:execute-api:*:${local.acct}:${id}/*", "arn:aws:apigateway:*::/apis/${id}*"]]),
    var.authority == "gateway" ? [] : [
      "arn:aws:secretsmanager:*:${local.acct}:secret:*-litellm-*",
      "arn:aws:ssm:*:${local.acct}:parameter/*/litellm/*",
      "arn:aws:logs:*:${local.acct}:log-group:*-litellm-*",
    ],
    var.authority == "foundation" ? [] : ["${local.secret}fdn-*", "${local.secret}foundation-langfuse*", "${local.secret}dockerhub-credentials-*"],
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
        # Nobody can write or remove an "aws:" tag. The signing secret must stay readable: CodeBuild
        # puts it into the build's environment with this role.
        Sid       = "ControlStacks"
        Effect    = "Deny"
        NotAction = "secretsmanager:GetSecretValue"
        Resource  = "*"
        Condition = { StringLike = { "aws:ResourceTag/aws:cloudformation:stack-name" = local.control_names } }
      },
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
        # a deployment, approval or lease row has another key and is refused, and so is no key.
        Sid      = "ControlRows"
        Effect   = "Deny"
        Action   = "dynamodb:*"
        Resource = concat([for n in local.control_names : "arn:aws:dynamodb:*:${local.acct}:table/${n}"], [var.lock_table_arn])
        Condition = {
          "ForAllValues:StringNotLike" = { "dynamodb:LeadingKeys" = ["${local.state_bucket}/*"] }
        }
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
        { Sid = "IssuedSecrets", Effect = "Deny", Action = "secretsmanager:*", Resource = local.foreign_secrets },
        {
          # EC2 ARNs hold no name. Changing the tag is denied with everything else, so it cannot
          # be removed first; adding it to a build's own resource only locks the build out.
          Sid       = "ControlNetwork"
          Effect    = "Deny"
          Action    = local.ec2_changes
          Resource  = "*"
          Condition = { StringLike = { "aws:ResourceTag/Name" = local.control_names } }
        },
      ],
      [for s in [
        {
          Sid       = "OwnStagedReadOnly"
          Effect    = "Deny"
          NotAction = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
          Resource  = local.own_staged_secrets
        },
      ] : s if length(local.own_staged_secrets) > 0],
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
          # A private zone tied to the control network would answer its name lookups.
          Sid       = "ControlResolver"
          Effect    = "Deny"
          Action    = ["route53:AssociateVPCWithHostedZone", "route53:CreateHostedZone"]
          Resource  = "*"
          Condition = { "ForAnyValue:StringLike" = { "route53:VPCs" = [for id in var.control.vpc_ids : "VPCId=${id},*"] } }
        },
      ] : s if length(var.control.vpc_ids) > 0],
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
            var.authority == "gateway" ? [] : ["arn:aws:ssm:*:${local.acct}:parameter/*/litellm/*"],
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
      [for s in [
        {
          Sid       = "GatewayNetwork"
          Effect    = "Deny"
          Action    = local.ec2_changes
          Resource  = "*"
          Condition = { StringEquals = { "aws:ResourceTag/Module" = "llm-gateway" } }
        },
      ] : s if var.authority != "gateway"],
    )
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
        { Sid = "Workload", Effect = "Allow", Action = local.workload, Resource = "*" },
        # Apart from the rest: no workload may report as a gateway key cleanup.
        { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringNotLike = { "cloudwatch:namespace" = "*-key-cleanup" } } },
        { Sid = "ControlPlane", Effect = "Deny", Action = "*", Resource = local.workload_denied },
      ],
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

  identity_documents = {
    allow-provisioning = jsonencode(local.allow_provisioning)
    allow-iam          = jsonencode(local.allow_iam)
    guard-names        = jsonencode(local.guard_names)
    guard-peers        = jsonencode(local.guard_peers)
    guard-control      = jsonencode(local.guard_control)
    guard-identified   = jsonencode(local.guard_identified)
    guard-escalation   = jsonencode(local.guard_escalation)
  }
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
      error_message = "${each.key} of the ${var.authority} build is over IAM's size limit. Use fewer or shorter extra_protected_name_prefixes, or list fewer legacy_iam_arns."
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
