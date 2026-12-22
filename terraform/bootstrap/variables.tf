variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "allowed_branch" {
  description = "The only branch whose workflows may assume the role."
  type        = string
  default     = "main"
}

variable "github_repo" {
  description = "The repo allowed to assume the role, as owner/name."
  type        = string

  validation {
    condition     = can(regex("^[^/]+/[^/]+$", var.github_repo))
    error_message = "github_repo must look like owner/name."
  }
}
