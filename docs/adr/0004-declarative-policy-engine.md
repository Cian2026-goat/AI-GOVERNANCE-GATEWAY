# ADR 0004: Declarative policy as a pure function

- **Status:** Accepted (clarified by [ADR 0006](0006-default-decision-versus-failure-behaviour.md))
- **Date:** 2026-12-19

## Context
Security decisions must be explainable, reviewable by non-developers, and testable case by case. Operators should change behaviour without modifying code.

## Decision
Policies are declared in `policies.yaml`, validated against a schema at start-up (an invalid file prevents start-up). The engine is a **pure function**: given the same normalised input, detections and policy, it always returns the same decision and the same list of matched rules. Rules are evaluated in a fixed order and the **most restrictive decision wins**: `BLOCK` > `REQUIRE_APPROVAL` > `REDACT` > `ALLOW`. Anything not matched falls to `default_decision`, set to `BLOCK` in the example policy.

## Alternatives considered
- **Rules hard-coded in the application:** rejected. Every change needs a release, and review by non-developers is impractical.
- **Open Policy Agent (Rego):** powerful and standard, rejected for v1 because it adds a runtime dependency and a language to learn for a small rule set. Can be revisited if policies grow complex.
- **Python expressions in config:** rejected. Arbitrary code in policy files is itself an attack surface.

## Consequences
- **Positive:** each rule can have unit tests, decisions are reproducible, and the audit log can cite the exact rule IDs and policy version.
- **Negative:** YAML is less expressive than a full policy language. Complex conditions may need new detector types in code.
- **Follow-up:** version the policy file and record its version in every audit entry (threat T11).
