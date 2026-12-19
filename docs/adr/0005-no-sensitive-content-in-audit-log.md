# ADR 0005: No sensitive content in the audit log

- **Status:** Accepted
- **Date:** 2026-12-19

## Context
An audit log that stores prompts and responses becomes a second copy of the sensitive data the gateway exists to protect, with a longer retention period and often wider access.

## Decision
Audit entries never contain request or response content. They store the SHA-256 fingerprint of the normalised input, entity types and counts detected (for example `credit_card: 1`), rule IDs, decision, policy version, client ID, correlation ID and timing. Fingerprints use a keyed hash or salt so that low-entropy inputs cannot be recovered by guessing.

## Alternatives considered
- **Store full content, encrypted:** rejected for v1. It creates a key-management and access problem and still concentrates sensitive data.
- **Store redacted content:** rejected. Redaction is imperfect by nature, so missed items would end up in the log.
- **Store nothing but the decision:** rejected. Without fingerprints and entity counts an auditor cannot correlate an incident with a decision.

## Consequences
- **Positive:** the log can be shared with auditors and exported to a SIEM without being a leak source.
- **Negative:** investigations cannot replay the original text. Debugging detection errors requires reproducing the input separately.
- **Follow-up:** automated test that scans the log after the full test suite for any known corpus PII (threat T8).
