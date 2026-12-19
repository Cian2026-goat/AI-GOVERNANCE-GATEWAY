# Architecture Decision Records

An ADR records one significant technical decision: its context, the alternatives considered, and the consequences. ADRs are short (about one page), numbered, and kept in the repository.

## Rules

- One decision per file, named `NNNN-short-title.md`.
- An accepted ADR is not edited. To change a decision, write a new ADR and mark the old one `Superseded by NNNN`.
- Alternatives must be real options with the actual reason for rejection.

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-fail-closed-by-default.md) | Fail-closed by default | Accepted |
| [0002](0002-hash-chained-signed-audit-log.md) | Hash-chained, signed audit log | Accepted |
| [0003](0003-implementation-language.md) | Implementation language | Proposed |
| [0004](0004-declarative-policy-engine.md) | Declarative policy as a pure function | Accepted |
| [0005](0005-no-sensitive-content-in-audit-log.md) | No sensitive content in the audit log | Accepted |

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
