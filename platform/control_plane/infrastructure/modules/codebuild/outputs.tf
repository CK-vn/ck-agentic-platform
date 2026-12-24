output "projects" {
  description = "The three deployment projects by authority: shared, gateway, foundation."
  value       = { for k, p in aws_codebuild_project.deployment : k => { name = p.name, arn = p.arn } }
}

output "project_name" {
  description = "Name of the shared project"
  value       = aws_codebuild_project.deployment["shared"].name
}

output "project_arn" {
  description = "ARN of the shared project"
  value       = aws_codebuild_project.deployment["shared"].arn
}

output "role_arn" {
  description = "Service role of the shared project"
  value       = aws_iam_role.codebuild["shared"].arn
}
