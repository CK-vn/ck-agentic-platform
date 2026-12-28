# The LiteLLM console's edge gate. Offline (mock providers, plan only), on the module itself.
# The mocks are those of the module's own mandatory_guardrail.tftest.hcl, which is put before this.

override_resource {
  target          = random_password.redis_password
  override_during = plan
  values          = { result = "redis-password-generated" }
}
override_resource {
  target          = random_password.origin_verify
  override_during = plan
  values          = { result = "origin-verify-generated" }
}
override_resource {
  target          = random_bytes.salt
  override_during = plan
  values          = { base64 = "salt-base64", hex = "salt-hex" }
}
override_resource {
  target          = aws_security_group.alb
  override_during = plan
  values          = { id = "sg-alb" }
}
override_resource {
  target          = aws_security_group.ecs_tasks
  override_during = plan
  values          = { id = "sg-ecs-tasks" }
}
override_resource {
  target          = aws_security_group.redis
  override_during = plan
  values          = { id = "sg-redis" }
}
override_resource {
  target          = aws_security_group.postgres
  override_during = plan
  values          = { id = "sg-postgres" }
}

run "with_its_key_the_console_is_behind_the_gate" {
  command = plan
  variables {
    fsi_app_signing_secret = "signing-key-value"
    ava_ui_login_url       = "https://ava.example.com/"
  }

  assert {
    condition     = strcontains(nonsensitive(aws_cloudfront_function.auth[0].code), "signing-key-value") && strcontains(aws_cloudfront_function.auth[0].code, "litellm-admin")
    error_message = "the gate does not verify with this gateway's key and audience"
  }
  assert {
    condition     = [for f in one(aws_cloudfront_distribution.litellm[0].default_cache_behavior).function_association : f.event_type if f.event_type == "viewer-request"] == ["viewer-request"]
    error_message = "the gate is not in front of the console"
  }
}

run "only_the_tasks_reach_the_cache_and_the_database" {
  command = plan

  assert {
    condition = alltrue([for group in [aws_security_group.redis, aws_security_group.postgres] :
      length(group.ingress) == 1 && alltrue([for rule in group.ingress : length(coalesce(rule.cidr_blocks, [])) + length(coalesce(rule.ipv6_cidr_blocks, [])) + length(coalesce(rule.prefix_list_ids, [])) == 0 && !coalesce(rule.self, false) && rule.security_groups == toset(["sg-ecs-tasks"])])
    ])
    error_message = "the cache or PostgreSQL accepts more than the tasks' security group"
  }
  assert {
    condition     = aws_elasticache_replication_group.redis.security_group_ids == toset(["sg-redis"]) && aws_rds_cluster.postgres.vpc_security_group_ids == toset(["sg-postgres"]) && one(aws_ecs_service.litellm.network_configuration).security_groups == toset(["sg-ecs-tasks"])
    error_message = "a checked security group is not the one in use"
  }
  assert {
    condition     = length(aws_security_group.ecs_tasks.ingress) == 1 && one(aws_security_group.ecs_tasks.ingress).security_groups == toset(["sg-alb"]) && length(coalesce(one(aws_security_group.ecs_tasks.ingress).cidr_blocks, [])) == 0
    error_message = "the tasks accept more than the load balancer"
  }
}

run "the_cache_asks_for_its_password_and_the_tasks_have_it" {
  command = plan
  variables {
    # The older way to give the console its key: it must stay out of the task definition as well.
    master_key            = "legacy-master-key-value"
    master_key_secret_arn = ""
  }

  assert {
    condition     = nonsensitive(aws_elasticache_replication_group.redis.auth_token) == "redis-password-generated" && aws_elasticache_replication_group.redis.auth_token_update_strategy == "SET"
    error_message = "the cache does not ask for the generated password"
  }
  assert {
    condition     = tobool(aws_elasticache_replication_group.redis.transit_encryption_enabled) && aws_elasticache_replication_group.redis.transit_encryption_mode == "required"
    error_message = "the cache accepts connections without TLS"
  }
  assert {
    condition     = nonsensitive(jsondecode(aws_secretsmanager_secret_version.litellm.secret_string)).redis_password == "redis-password-generated" && nonsensitive(jsondecode(aws_secretsmanager_secret_version.litellm.secret_string)).database_url == "postgresql://litellm:test-only@pg.test.internal:5432/litellm"
    error_message = "the secret does not hold what the tasks connect with"
  }
  assert {
    condition = {
      for s in jsondecode(nonsensitive(aws_ecs_task_definition.litellm.container_definitions))[0].secrets : s.name => s.valueFrom if contains(["DATABASE_URL", "REDIS_PASSWORD"], s.name)
      } == {
      DATABASE_URL   = "arn:aws:secretsmanager:us-east-1:111122223333:secret:gw-test-AbCdEf:database_url::"
      REDIS_PASSWORD = "arn:aws:secretsmanager:us-east-1:111122223333:secret:gw-test-AbCdEf:redis_password::"
    }
    error_message = "LiteLLM does not get its database URL and cache password by reference"
  }
  assert {
    condition     = { for e in jsondecode(nonsensitive(aws_ecs_task_definition.litellm.container_definitions))[0].environment : e.name => e.value }["REDIS_SSL"] == "True"
    error_message = "LiteLLM connects to its cache without TLS"
  }
}
