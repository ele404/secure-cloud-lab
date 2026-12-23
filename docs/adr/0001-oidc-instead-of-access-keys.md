# ADR 0001: GitHub Actions uses OIDC, not access keys

## Status

Accepted.

## Context

The pipeline needs AWS credentials to run the audit. The obvious way is to create an IAM user, generate an access key, and store it as a GitHub secret.

That is exactly the pattern my own tools flag as risky: long-lived access keys. They do not expire, they are copied into CI, and they are the single most common thing found in leaked repositories and breached pipelines (the March 2026 Trivy incident stole precisely these from CI runners).

## Decision

Use GitHub's OIDC federation instead. The `bootstrap` Terraform creates an OIDC identity provider and an IAM role whose trust policy only allows this specific repository to assume it. The workflow requests a short-lived token at run time; no static key exists anywhere.

The role gets only the AWS-managed `SecurityAudit` policy (read-only).

## Consequences

- No access key to store, rotate or leak.
- Credentials last minutes, not forever, and are scoped to one repository and one branch (`main` by default): the trust policy checks the token's `sub` claim with `StringEquals` on `repo:OWNER/NAME:ref:refs/heads/main`, so another branch or a pull request cannot assume the role.
- Any step of a job with `id-token: write` can ask for the token, so downloads happen in a separate job without that permission.
- One-time setup is more involved (the bootstrap step), and you must put the role ARN in a repository secret.
- If the repo name changes, the trust policy must be updated.

This is the same choice a real team would make, and it makes the pipeline consistent with what the audit tool recommends.
