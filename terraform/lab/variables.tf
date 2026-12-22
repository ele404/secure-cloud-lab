variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "secure" {
  description = "false = intentionally insecure (for the audit to find); true = fixed."
  type        = bool
  default     = false
}

variable "name_prefix" {
  description = "Name prefix for the lab resources."
  type        = string
  default     = "secure-cloud-lab"
}

variable "suffix" {
  description = "A suffix to make the bucket name globally unique."
  type        = string
}
