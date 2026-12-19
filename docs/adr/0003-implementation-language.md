# ADR 0003: Implementation language

- **Status:** Proposed (to be confirmed before the first code commit)
- **Date:** 2026-12-19

## Context
The gateway needs HTTP serving, schema validation, text normalisation, regex and NER-based detection, Ed25519 signing, and a large automated test suite including fuzzing. Targets in the specification are p95 added latency of 100 ms or less on 2,000-token requests. The maintainer is a solo developer and iteration speed matters more than peak throughput for v1.

## Decision
Use **Python 3.12** with an ASGI framework (FastAPI or Starlette), `pydantic` for schemas, the `cryptography` package for Ed25519, `pytest` and `hypothesis` for tests, and `ruff` and `mypy` for quality gates.

## Alternatives considered
- **Go:** strong concurrency, a single static binary, easy minimal containers, better tail latency. Rejected for v1 because the PII and NLP detection ecosystem is much thinner, which would force reimplementation or external services, and iteration is slower for this project.
- **Rust:** best safety and performance, but the learning curve and ecosystem gaps would delay the MVP.
- **Node.js/TypeScript:** good for an OpenAI-compatible proxy, but weaker for NER tooling and for the maintainer's existing skills.

## Consequences
- **Positive:** fast iteration, mature detection and testing libraries, easy contributions.
- **Negative:** higher per-request overhead and the GIL limit throughput. Container images are larger.
- **Follow-up:** benchmark early. If the p95 target is missed after optimisation (staged detection, multiple workers), write a new ADR to move the hot path to a compiled language or split detectors into a separate service.
