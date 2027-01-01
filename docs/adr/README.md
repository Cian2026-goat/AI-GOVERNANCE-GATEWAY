# Architecture Decision Records

An ADR records one significant technical decision: its context, the alternatives considered, and the consequences. ADRs are short (about one page), numbered, and kept in the repository.

## Rules

- One decision per file, named `NNNN-short-title.md`.
- An accepted ADR is not edited. To change a decision, write a new ADR and mark the old one `Superseded by NNNN`.
- Alternatives must be real options with the actual reason for rejection.

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-fail-closed-by-default.md) | Fail-closed by default | Accepted (clarified by 0006) |
| [0002](0002-hash-chained-signed-audit-log.md) | Hash-chained, signed audit log | Accepted |
| [0003](0003-implementation-language.md) | Implementation language: Go | Accepted |
| [0004](0004-declarative-policy-engine.md) | Declarative policy as a pure function | Accepted (clarified by 0006) |
| [0005](0005-no-sensitive-content-in-audit-log.md) | No sensitive content in the audit log | Accepted |
| [0006](0006-default-decision-versus-failure-behaviour.md) | Default decision versus failure behaviour | Accepted |
| [0007](0007-strict-policy-loading.md) | Strict policy loading and the YAML dependency | Accepted |
| [0008](0008-audit-log-format-and-verification.md) | Audit log format and verification | Accepted |
| [0009](0009-detection-and-redaction.md) | Detection and redaction | Accepted |
| [0010](0010-request-pipeline.md) | Request pipeline of the proxy | Accepted |

## Template

```markdown
# ADR NNNN: Title

- **Status:** Proposed | Accepted | Superseded by NNNN
- **Date:** YYYY-MM-DD

## Context
What problem or constraint forces a decision?

## Decision
What we decided, in one or two sentences.

## Alternatives considered
- **Option A:** why rejected.
- **Option B:** why rejected.

## Consequences
- **Positive:** ...
- **Negative:** ...
- **Follow-up:** what must be done or measured.
```
