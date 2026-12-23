# Runbook: the full before/after cycle

This walks through the whole demonstration. Do it in a throwaway AWS account, and tear everything down at the end.

## Prerequisites

- A test AWS account and admin credentials for the one-time bootstrap.
- Terraform 1.5+, Python 3.9+, and the [aws-security-audit](https://github.com/ele404/aws-security-audit) tool.
- A budget alert on the account (see my terraform-aws-baseline `budget-alert` module). Set it before you start.

## 1. One-time bootstrap (OIDC role)

```
cd terraform/bootstrap
terraform init
terraform apply -var 'github_repo=ele404/secure-cloud-lab'
```

Copy the `role_arn` output into the repository as the secret `AWS_AUDIT_ROLE_ARN`. This lets the GitHub Actions workflow run the audit without any access key (ADR 0001).

The tool is taken at the commit written in `ref:` in `.github/workflows/audit.yml`. Update it by hand when aws-security-audit changes, after reading the changes.

Start the workflow by hand from the Actions tab. For the weekly run as well, set the repository variable `AUDIT_SCHEDULE` to `on`. The workflow clones `aws-security-audit` without credentials, so that repository must be public.

## 2. Build the insecure environment

```
cd ../lab
terraform init
terraform apply -var 'secure=false' -var 'suffix=YOUR-UNIQUE-SUFFIX'
```

This creates a bucket without Block Public Access and a security group with SSH open to the world, on purpose.

## 3. Audit it (the "before")

```
cd /path/to/aws-security-audit
python -m aws_audit all --region eu-west-1 -o before.json
```

You should see a HIGH finding for SSH open to the internet, a MEDIUM one for the bucket (all four Block Public Access settings turned off) and, unless your account already has it, a MEDIUM one for the missing account-level Block Public Access. Note the risk score.

## 4. Fix it, in code

Back in `terraform/lab`, apply the same configuration with the toggle flipped:

```
terraform apply -var 'secure=true' -var 'suffix=YOUR-UNIQUE-SUFFIX'
```

The diff Terraform shows you *is* the fix: Block Public Access turns on, encryption and a TLS-only policy appear, the open SSH rule is removed. This is the point of the lab (ADR 0002).

## 5. Audit again (the "after")

```
python -m aws_audit all --region eu-west-1 -o after.json
```

The SSH and bucket findings are gone. The account-level Block Public Access finding stays: the lab manages only its own bucket, not account-wide settings. To clear it too, turn it on account-wide (terraform-aws-baseline's example does it with `aws_s3_account_public_access_block`, or the S3 console under *Block Public Access settings for this account*).

## 6. Compare

```
python3 /path/to/secure-cloud-lab/scripts/compare.py before.json after.json --markdown diff.md
```

You get the before/after score and exactly which findings were fixed. If the command says that the reports cannot be compared, or that something is not verified, repeat the audit with the same options and an up to date aws-security-audit, and read its errors: do not edit the JSON. That `diff.md` is the artefact worth showing (with a real run's numbers). It names real resources, and Git ignores it: remove account IDs and bucket names before publishing it.

## 7. Tear down

```
cd terraform/lab
terraform destroy -var 'secure=true' -var 'suffix=YOUR-UNIQUE-SUFFIX'
```

Then, if you are done with the whole lab, the bootstrap too:

```
cd ../bootstrap
terraform destroy -var 'github_repo=ele404/secure-cloud-lab'
```

Confirm nothing is left running (there is no NAT gateway here, so the ongoing cost is near zero, but check anyway). The budget alert is your backstop.

## If the insecure bucket will not become public

New accounts block public buckets at the account level. That is AWS doing the right thing. The audit still flags the missing bucket-level Block Public Access, so the before/after still works. If you specifically want to demonstrate a truly public bucket, you would have to turn off the account-level setting first, which this lab does not do on purpose.
