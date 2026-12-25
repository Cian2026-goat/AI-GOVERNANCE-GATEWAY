# ADR 0001: Fail-closed by default

- **Status:** Accepted (clarified by [ADR 0006](0006-default-decision-versus-failure-behaviour.md))
- **Date:** 2026-12-19

## Context
The gateway intercepts requests that may contain sensitive data or prompt injections. Internal failures will happen: parsing errors, a detector timing out, an unreadable policy, a log that cannot be written, an overloaded process. For each, the gateway must choose between forwarding the request unchecked or refusing it.

## Decision
When a control fails, times out, or cannot give a confident answer, the gateway blocks the request (decision `BLOCK`, HTTP 503 for infrastructure failures) and records the incident. The global default is `default_decision: BLOCK`. Failure behaviour can be configured per route, but the default is strict and any relaxation must be explicit in `policies.yaml`.

## Alternatives considered
- **Fail-open with a warning:** rejected. For personal or confidential data, an outage would turn into a data leak, and attackers could provoke failures on purpose to bypass controls.
- **Fail-open for some detectors, closed for others:** rejected for v1. It makes the safety property hard to state and test. May be revisited with per-route policy.
- **Queue and retry later:** rejected for v1. It adds state and latency, and still needs a decision when the retry fails.

## Consequences
- **Positive:** a bug, a crash or an overload cannot silently disable protection. The guarantee is simple to test by fault injection.
- **Negative:** the gateway becomes a single point of failure. Users may see more refusals, especially from false positives or component outages.
- **Follow-up:** provide shadow mode for safe rollout (see README), a circuit breaker towards upstream providers, and clear alerting. Add fault-injection tests for every detector (threat T5 in the threat model).
