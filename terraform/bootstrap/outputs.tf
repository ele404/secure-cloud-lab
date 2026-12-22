output "role_arn" {
  description = "Put this in the GitHub Actions workflow as the role to assume."
  value       = aws_iam_role.audit.arn
}
