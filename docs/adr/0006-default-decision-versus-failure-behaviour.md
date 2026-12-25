# ADR 0006: Default decision versus failure behaviour

- **Status:** Accepted
- **Date:** 2026-12-22
- **Clarifies:** [ADR 0001](0001-fail-closed-by-default.md), [ADR 0004](0004-declarative-policy-engine.md)

## Context
ADR 0001 and ADR 0004, and the first `policies.example.yaml`, used `default_decision: BLOCK` to express "block by default". While implementing the engine this turned out to conflate two different things. If the decision for requests that match **no rule** is `BLOCK`, then every clean request (no PII, no injection, nothing detected) matches no rule and is refused, so the gateway blocks all legitimate traffic. Fail-closed is meant to protect against **failures**, not to reject clean content.

## Decision
Two separate behaviours:

1. **Content decision.** `default_decision` is the decision when no rule matches. The example policy sets it to `ALLOW`. Operators who want deny-by-default must add explicit allow rules, which is a deliberate configuration choice.
2. **Failure behaviour.** Any internal failure (no policy loaded, invalid policy, detector error or timeout, audit log write failure, malformed detector output) results in `BLOCK`, independent of `default_decision`.

The engine enforces the second point by construction: a nil engine returns `BLOCK`, an invalid policy cannot be loaded, and a detection score that is NaN or outside [0, 1] is treated as 1.0.

## Alternatives considered
- **Keep `default_decision: BLOCK`:** rejected, because it blocks all clean traffic unless every route is covered by explicit allow rules.
- **Remove `default_decision` and always allow unmatched requests:** rejected, because operators need the option of deny-by-default for high-assurance deployments.
- **Make the failure behaviour configurable per route in v0.1:** deferred. The default stays strict; per-route relaxation is future work and requires its own ADR.

## Consequences
- **Positive:** the guarantee "failures never let unchecked traffic through" is separate from the content policy, and can be tested on its own (threat T5).
- **Negative:** deny-by-default now requires explicit allow rules, which is more work for strict deployments.
- **Follow-up:** `policies.example.yaml` and the threat model (T11) are updated accordingly. The specification document still shows `default_decision: BLOCK` in its policy example and must be corrected.
