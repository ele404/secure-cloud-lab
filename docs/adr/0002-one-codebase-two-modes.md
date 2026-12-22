# ADR 0002: one codebase, a secure/insecure toggle

## Status

Accepted.

## Context

The lab needs to show both the problem (insecure infrastructure the audit finds) and the fix (secure infrastructure the audit passes). Two options:

1. Two separate Terraform configurations, insecure and secure.
2. One configuration with a `secure` variable that switches between them.

## Decision

One configuration with a `secure` boolean. `apply -var 'secure=false'` builds the insecure environment; `apply -var 'secure=true'` fixes it. The same resources, different settings.

## Consequences

- The fix is visibly a *code change to one value*, which is the lesson: security fixes are reviewable diffs, not console clicking.
- The before/after audit compares the two states of the same infrastructure, which is a fair comparison.
- The insecure mode is clearly labelled (`Mode = insecure` tag, `INSECURE on purpose` in the rule description) so no one mistakes it for a real configuration.
- A real project would not keep an "insecure mode" switch; this exists only to demonstrate. That is stated in the README so it is not taken as a pattern to copy.

## Note on account defaults

New AWS accounts enable account-level Block Public Access by default, which can prevent the insecure bucket from actually becoming public. That is AWS protecting you, and it is fine: the audit still reports the missing bucket-level settings. The runbook explains this.
