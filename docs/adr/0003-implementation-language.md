# ADR 0003: Implementation language: Go

- **Status:** Accepted
- **Date:** 2026-12-22

## Context
The gateway is infrastructure: it sits on the request path, enforces policy, applies timeouts, and must stay fail-closed under load and component failure. It needs HTTP serving and reverse proxying, SHA-256 hashing, Ed25519 signing, JSON handling, and a large automated test suite including fuzzing. The supply chain of a security tool is itself part of its attack surface. The maintainer chose to build the project in Go.

An earlier draft of this ADR proposed Python mainly for its PII and NLP ecosystem. That advantage matters for model-based detection (NER), which is not part of v0.1: the first detectors are regular expressions with validation (Luhn, IBAN checksum) and dictionaries.

## Decision
Use **Go** for the gateway. Prefer the standard library: `net/http` and `httputil` for the proxy, `crypto/ed25519` and `crypto/sha256` for the audit log, `encoding/json`, and the built-in `testing` package with its fuzzing support. Quality gates: `gofmt`, `go vet` and `go test -race` in CI.

Third-party dependencies are allowed only with a written justification, for example a YAML parser for `policies.yaml`.

## Alternatives considered
- **Python 3.12 or newer:** faster prototyping and a richer NLP ecosystem. Rejected for the core because it brings a larger runtime and dependency tree, requires pinned environments, and has lower headroom for latency and concurrency on the critical path. It remains a reasonable choice for an isolated detector service.
- **Rust:** strongest safety and performance, but the learning curve would delay the MVP.
- **Hybrid from the start (Go gateway plus a Python detector service):** rejected for v0.1. It adds a second runtime, a network boundary to secure, and a new failure mode to handle fail-closed.

## Consequences
- **Positive:** a single static binary and a minimal container image; a tiny dependency surface that is easier to audit; solid concurrency and timeout primitives for the proxy.
- **Negative:** more verbose parsing and validation code; a thinner ecosystem for PII and NLP detection; contributors need Go.
- **Follow-up:** when model-based detection is needed (planned for v0.3), write a new ADR to run it as a separate service called with a strict timeout, with failure treated as `BLOCK` (ADR 0001). Pin the Go toolchain version in CI once a release process exists.
