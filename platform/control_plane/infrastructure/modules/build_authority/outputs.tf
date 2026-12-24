output "iam_path" {
  description = "Path every role, policy and instance profile of this build must have."
  value       = local.iam_path
}

output "permissions_boundary_arn" {
  description = "Boundary every role of this build must carry."
  value       = local.boundary_arn
}

output "policies" {
  description = "The rendered documents, for the offline decision tests."
  value = {
    boundary = jsonencode(local.boundary_document)
    identity = local.identity_documents
  }
}
