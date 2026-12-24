# Unused since the cache admits the tasks only. It stays for one release: an existing foundation's
# redis_server_sg rule still names it, and Terraform would delete it before changing that rule, which
# AWS refuses. Remove it in a later release, once every foundation has been redeployed.
resource "aws_security_group" "redis_client_sg" {
  name        = "${var.name}-redis-client-sg"
  description = "Security group for redis client"
  vpc_id      = var.vpc_id

  # Allow all outbound traffic
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "redis-client-sg"
  }
}

# Security Group for the Valkey/Redis cluster itself
resource "aws_security_group" "redis_server_sg" {
  name        = "${var.name}-redis-server-sg"
  description = "Security group for redis server"
  vpc_id      = var.vpc_id

  # Only the service's own tasks. The VPC may hold other workloads.
  ingress {
    description     = "Langfuse tasks"
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.ecs_tasks.id]
  }

  # Allow all outbound traffic
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "redis-server-sg"
  }
}

# ElastiCache Subnet Group to define which subnets the cluster can use
resource "aws_elasticache_subnet_group" "redis_subnet_group" {
  name       = "${var.name}-redis-cluster"
  subnet_ids = var.private_subnet_ids

  tags = {
    Name = "${var.name}-redis-cluster-subnet-group"
  }
}

# The ElastiCache Replication Group (the Valkey cluster)
resource "aws_elasticache_replication_group" "redis" {
  depends_on                    = [null_resource.service_linked_roles]
  replication_group_id          = "${var.name}-langfuse-cache"
  description                   = "Langfuse Cache/Queue Replication Group"
  node_type                     = var.cache_node_type
  engine                        = "valkey"
  engine_version                = "7.2"
  port                          = 6379
  parameter_group_name          = "default.valkey7"
  automatic_failover_enabled    = false
  num_cache_clusters            = 1
  subnet_group_name             = aws_elasticache_subnet_group.redis_subnet_group.name
  security_group_ids            = [aws_security_group.redis_server_sg.id]
  snapshot_retention_limit      = 3
  snapshot_window               = "19:00-21:00"
  maintenance_window            = "mon:21:00-mon:22:30"
  auto_minor_version_upgrade    = false
  transit_encryption_enabled    = true
  transit_encryption_mode       = "required"
  # SET: the token is the only way in. The provider's default (ROTATE) would leave a live group that
  # had no token open to clients without one. docs/secure-build-boundary.md has the steps for one.
  auth_token                    = random_password.redis_password.result
  auth_token_update_strategy    = "SET"

  tags = {
    Name = "${var.name}-langfuse-cache"
  }
}
