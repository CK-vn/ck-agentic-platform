# Plans a supported template without AWS (test_template_networks.py adds the other providers, the
# variables and the run). What a plan cannot know gets a value that says where it comes from.
mock_provider "aws" {
  override_during = plan

  mock_resource "aws_vpc" {
    defaults = { id = "vpc-0own" }
  }
  mock_resource "aws_subnet" {
    defaults = { id = "subnet-0own1" }
  }
  mock_resource "aws_security_group" {
    defaults = { id = "sg-0own" }
  }
  # The foundation's `existing_vpc_id` is the control plane's by default.
  mock_data "aws_subnets" {
    defaults = { ids = ["subnet-0control1", "subnet-0control2"] }
  }
  mock_data "aws_subnet" {
    defaults = { availability_zone_id = "use1-az1" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1b", "us-east-1c"] }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { value = "arn:aws:kms:us-east-1:111122223333:key/k" }
  }
  mock_data "aws_secretsmanager_secret_version" {
    defaults = { secret_string = "{\"langfuse_admin_password\":\"only-in-this-plan\"}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1", name = "us-east-1", id = "us-east-1" }
  }
}
