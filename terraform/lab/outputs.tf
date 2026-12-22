output "mode" {
  description = "Which mode this was applied in."
  value       = var.secure ? "secure" : "insecure"
}

output "bucket_name" {
  value = aws_s3_bucket.data.id
}

output "security_group_id" {
  value = aws_security_group.app.id
}
