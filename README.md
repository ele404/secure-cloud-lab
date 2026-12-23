# secure-cloud-lab

The capstone that ties my toolkit together. Terraform builds an intentionally insecure AWS environment; my [aws-security-audit](https://github.com/ele404/aws-security-audit) tool finds the problems; a one-line change to the Terraform fixes them; a GitHub Actions pipeline (authenticated with OIDC, no static keys) runs the audit; and a compare script shows the risk score dropping, with the exact findings that were fixed.

It demonstrates the whole loop a cloud security engineer works in: **find weaknesses, fix them as code, prove the fix.**

## The loop

```mermaid
flowchart LR
  tf[Terraform: insecure] --> audit1[aws-security-audit: before]
  audit1 --> fix[Flip secure = true: one code change]
  fix --> tf2[Terraform: secure] --> audit2[aws-security-audit: after]
  audit2 --> compare[compare.py: score dropped, findings fixed]
```

## What's here

| Part | What it does |
|---|---|
| `terraform/bootstrap/` | One-time: an OIDC provider and an IAM role that only this repo can assume (no access keys) |
| `terraform/lab/` | The lab environment, insecure or secure depending on one variable |
| `scripts/compare.py` | Diffs two audit reports: what was fixed, what remains, what is new, and the score change |
| `scripts/ci_summary.py` | Checks that a report is complete and prints only the counts, for the pipeline's public log |
| `.github/workflows/audit.yml` | Runs the audit via OIDC; the full report is uploaded only if the repository is private |
| `docs/runbook.md` | The full before/after walkthrough |
| `docs/adr/` | The two design decisions, written up |

## The key idea: fixing security is a code diff

The lab uses one Terraform configuration with a `secure` toggle:

```
terraform apply -var 'secure=false'   # insecure: the audit finds HIGH issues
terraform apply -var 'secure=true'    # fixed: Block Public Access on, SSH closed, TLS enforced
```

Flipping that one variable turns on Block Public Access, adds encryption and a TLS-only policy, and removes the SSH-open rule. The **diff Terraform shows you is the fix** — reviewable, revertable, in version control. That is the lesson: cloud security fixes are pull requests, not console clicking. (Why one codebase with a toggle: [docs/adr/0002](docs/adr/0002-one-codebase-two-modes.md).)

## No static credentials

The pipeline authenticates to AWS with GitHub's OIDC federation, not a stored access key. The `bootstrap` Terraform creates a role that only this repository can assume, scoped to read-only `SecurityAudit`. No key to leak. Full reasoning in [docs/adr/0001](docs/adr/0001-oidc-instead-of-access-keys.md). This is the same long-lived-key risk my audit tool flags, avoided in the tool's own pipeline.

The workflow has two jobs. `prepare` downloads the audit tool at a fixed commit and its dependencies with their hashes, and cannot ask for an AWS token. `audit` can, but installs only what `prepare` already checked. Its log shows counts and nothing else, because the logs of a public repository are public.

## Run it

Follow [docs/runbook.md](docs/runbook.md). In short: bootstrap once, `apply -var 'secure=false'`, audit, `apply -var 'secure=true'`, audit again, compare, then `destroy`.

```
$ python3 scripts/compare.py before.json after.json
Risk score: 25 (Moderate) -> 5 (Low)  [-20]

Fixed:         2
Still present: 1
New:           0

== FIXED ==
  [HIGH    ] ec2/eu-west-1 sg-0123456789abcdef0 (secure-cloud-lab-app): Sensitive port open to the internet
  [MEDIUM  ] s3 secure-cloud-lab-data-SUFFIX: Public access block turned off

== STILL PRESENT ==
  [MEDIUM  ] s3 account: No account-level Block Public Access
```

That is the real output of the whole loop (apply, audit, fix, audit, compare) run against moto, an emulator of the AWS APIs, with the resource IDs shortened. On a real account the numbers can differ: if account-level Block Public Access is already on, the account finding is not there at all.

`compare.py` refuses to guess. "Fixed" means that a complete scan, with the same scope, no longer finds the problem:

- a report that is incomplete or malformed (no list of findings, no score, no record of which services were checked or which checks failed) is refused with exit code 2;
- so are two reports with a different account, services, regions or severity filter;
- if the later scan had errors, or either report does not say which account, regions or severity filter it used, what disappeared is listed as **not verified** instead of fixed, and the exit code is 3. Reports written by older versions of aws-security-audit have no regions or filter: they can still be read, but they prove nothing fixed. Neither do two CloudTrail-only reports, which do not know the account;
- if the earlier scan had errors, the output warns that what looks new may have been there already, and the exit code is 3 too.

`--markdown` never overwrites one of the two reports, however the path is written. The diff is created readable only by you, because it names real resources.

## Cost and safety

- Do this in a **throwaway AWS account**, and set a budget alert first (my terraform-aws-baseline `budget-alert` module).
- There is no NAT gateway here, so idle cost is near zero, but run `terraform destroy` when done anyway.
- The insecure mode is clearly labelled as intentional. **Do not copy it as a pattern.** It exists to be found by the audit.
- New AWS accounts may block the bucket from truly becoming public (account-level Block Public Access). That is fine; the audit still flags the missing bucket-level settings. See the runbook.

## Testing

The scripts have real unit tests (`python -m unittest discover -s tests`), which run in CI along with `terraform validate`. Both Terraform configurations pass `fmt -check`, `validate` (OpenTofu 1.13 with the AWS provider 5.100) and `tflint`. The whole runbook loop (insecure apply, audit, secure apply, audit, compare, destroy) and the bootstrap (OIDC provider, role trust and the `SecurityAudit` policy) have been run against moto, an emulator of the AWS APIs: the output above comes from that run. Nothing has been applied to real AWS yet, and GitHub has never actually assumed the role, so the OIDC flow itself has not been exercised end to end: the first real run is yours, following the runbook.

## Possible as a course project

This is close to what my ITS "Project work" could be: it spans infrastructure as code, cloud security, CI/CD and automation. Worth proposing to the course tutors.

## License

MIT, see [LICENSE](LICENSE).
