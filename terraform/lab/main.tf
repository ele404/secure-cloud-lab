# lab - l'ambiente del capstone. Una variabile, `secure`, decide se le risorse
# sono configurate MALE (per far scattare l'audit) o BENE (i loro finding spariscono).
#
#   terraform apply -var 'secure=false'   # ambiente insicuro, l'audit trova i problemi
#   terraform apply -var 'secure=true'    # correzione via codice: SSH e bucket tornano a posto
#   (resta solo il Block Public Access di account, che il lab non gestisce: vedi il runbook)
#
# E' lo stesso codice: cambi un valore, non riscrivi l'infrastruttura. Questo e' il
# punto del lab: le correzioni di sicurezza sono una modifica al codice, revisionabile.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

data "aws_vpc" "default" {
  default = true
}

locals {
  tags = {
    Project = "secure-cloud-lab"
    Mode    = var.secure ? "secure" : "insecure"
  }
}

# --- Bucket S3 -------------------------------------------------------------
resource "aws_s3_bucket" "data" {
  bucket        = "${var.name_prefix}-data-${var.suffix}"
  force_destroy = true # lab: permette terraform destroy anche con oggetti dentro
  tags          = local.tags
}

# Insicuro: blocca nulla. Sicuro: blocca tutto. E' l'interruttore principale.
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = var.secure
  ignore_public_acls      = var.secure
  block_public_policy     = var.secure
  restrict_public_buckets = var.secure
}

# Nella modalita' sicura aggiungiamo cifratura e policy TLS-only; in quella
# insicura li lasciamo fuori di proposito.
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  count  = var.secure ? 1 : 0
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "tls_only" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "tls_only" {
  count      = var.secure ? 1 : 0
  bucket     = aws_s3_bucket.data.id
  policy     = data.aws_iam_policy_document.tls_only.json
  depends_on = [aws_s3_bucket_public_access_block.data]
}

# --- Security group --------------------------------------------------------
resource "aws_security_group" "app" {
  name        = "${var.name_prefix}-app"
  description = "Lab security group"
  vpc_id      = data.aws_vpc.default.id
  tags        = local.tags
}

# Insicuro: SSH aperto a tutta internet (quello che l'audit segnala come HIGH).
# Sicuro: nessuna regola di ingresso.
resource "aws_vpc_security_group_ingress_rule" "ssh_open" {
  count             = var.secure ? 0 : 1
  security_group_id = aws_security_group.app.id
  description       = "INSECURE on purpose: SSH open to the world"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "all_out" {
  security_group_id = aws_security_group.app.id
  description       = "Allow all outbound"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}
