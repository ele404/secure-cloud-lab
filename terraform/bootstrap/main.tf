# bootstrap - si applica UNA volta sola. Crea:
#   * il provider OIDC per GitHub Actions
#   * un ruolo IAM che SOLO il tuo repository puo' assumere, via OIDC
#
# Cosi' la pipeline NON usa chiavi di accesso fisse (quelle che aws-security-audit
# segnala come rischiose e che finiscono spesso nei leak): ottiene credenziali
# temporanee al volo, legate al repository.
#
# Applicalo con le tue credenziali di amministratore del lab:
#   cd terraform/bootstrap
#   terraform init && terraform apply -var 'github_repo=ele404/secure-cloud-lab'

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

# Provider OIDC di GitHub Actions. Con il provider AWS 5.x la thumbprint viene
# gestita da AWS, quindi non serve indicarla a mano.
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["ffffffffffffffffffffffffffffffffffffffff"] # placeholder; AWS la sostituisce
}

# Policy di trust: il ruolo puo' essere assunto solo da token OIDC emessi per il
# tuo repository (qualsiasi branch). Restringi con un ref specifico se vuoi.
data "aws_iam_policy_document" "trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Solo i workflow di questo repo sul branch scelto (default main): un branch
    # qualunque o una pull request non possono assumere il ruolo.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:ref:refs/heads/${var.allowed_branch}"]
    }
  }
}

resource "aws_iam_role" "audit" {
  name               = "secure-cloud-lab-audit"
  assume_role_policy = data.aws_iam_policy_document.trust.json
  description        = "Assumed by GitHub Actions (OIDC) to run aws-security-audit read-only"
}

# La pipeline fa solo audit: le basta la policy gestita AWS di sola lettura per la
# sicurezza. Niente permessi di scrittura.
resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.audit.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}
