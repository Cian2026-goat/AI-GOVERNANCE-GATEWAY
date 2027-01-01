# ai-governance-gateway

> **Status: pre-alpha, design phase.** No release exists yet. Everything below describes the *intended* behaviour; the roadmap shows what is implemented.

A fail-closed governance and security proxy that sits between applications or AI agents and LLM providers. It exposes an OpenAI-compatible `/v1/chat/completions` endpoint, evaluates every request against a declarative policy, redacts sensitive data, and records each decision in a tamper-evident audit log.

## Why

Organisations such as public administrations, NGOs and hospitals want to use LLMs, but connected models and tools often run without a trust boundary, without control over actions, and without audit evidence. This project addresses five concrete risks:

1. Exfiltration of sensitive data (PII, secrets) to external APIs.
2. Direct and indirect prompt injection.
3. Uncontrolled agent actions with side effects.
4. Fail-open behaviour and weak resilience under load or component failure.
5. No verifiable record of who asked what and which policy applied.

## What it aims to provide

- **Declarative policy** (`policies.yaml`) producing one of four decisions per request: `ALLOW`, `REDACT`, `BLOCK`, `REQUIRE_APPROVAL`.
- **Fail-closed by default**: if a control fails or is unavailable, the request is blocked ([ADR 0001](docs/adr/0001-fail-closed-by-default.md)).
- **PII and secret detection** with validation (checksums, normalisation of encodings), tested on French and English.
- **Tamper-evident audit log**: hash-chained entries with signed checkpoints, verifiable by a third party with a public key ([ADR 0002](docs/adr/0002-hash-chained-signed-audit-log.md)).
- **No sensitive content in the log**: fingerprints and entity counts only ([ADR 0005](docs/adr/0005-no-sensitive-content-in-audit-log.md)).
- **Shadow mode** to observe decisions in production before enforcing them.
- **Perimeter hardening**: authentication, schema and size validation, rate limits, bounded timeouts, egress allowlist.
- **Adversarial test suite and published benchmarks** (detection rate, false positives, added latency).

## What it does not do

Stated up front, because a security tool should be honest about its limits:

- It does **not** claim to be unhackable, nor to detect 100 % of attacks, especially novel semantic bypasses.
- It does **not** replace a network firewall, a WAF or enterprise IAM.
- It cannot **guarantee** separation between instructions and untrusted data inside the model's context. It detects, labels and reduces privileges: that is a mitigation, not a guarantee.
- The audit log is **tamper-evident**, not tamper-proof. Detecting tail truncation or a full rewrite requires checkpoints published outside the host.
- Tool/action gating and human approval are **not in v1** (see roadmap).

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full analysis.

## Request pipeline (target design)

1. TLS, authentication, correlation ID.
2. Schema, size and encoding validation; rate limiting.
3. Text normalisation (Unicode, common encodings).
4. Detection: PII, secrets, injection patterns, per-source trust level.
5. Policy evaluation, most restrictive decision wins.
6. Enforcement (redact or reject); in shadow mode the decision is only recorded.
7. Audit entry written; if the write fails, the request is blocked.
8. Forward to an allowlisted provider with bounded timeouts.
9. Response filtering, second audit entry, reply to client.

## Try the gateway on your machine

Everything below runs locally. A fake provider stands in for the model and repeats what it receives, so you can see what the gateway let through. Use three terminals in the project folder (PowerShell shown; any shell works with its own syntax for environment variables).

**Terminal 1, the fake provider:**

```
go run ./cmd/mock-provider
```

**Terminal 2, the gateway.** First create a client key and the fingerprint key, then start it:

```
go run ./cmd/gateway newkey -client demo
```

It prints the API key (give it to the client) and, at the end, a line of the form `demo <fingerprint>`. Save that last line, without the leading spaces, in a file named `demo-keys.txt`. Then:

```
$env:AIGW_AUDIT_MAC_KEY = (go run ./cmd/gateway newmac 2>$null)
$env:AIGW_UPSTREAM_API_KEY = "any-value-for-the-fake-provider"
go run ./cmd/gateway serve -policy examples/local/policies.yaml -keys demo-keys.txt -audit-log demo-gw-audit.jsonl -upstream http://127.0.0.1:9090/v1/chat/completions -insecure-upstream
```

**Terminal 3, a request** (replace `PASTE_THE_API_KEY`):

```
$h = @{ Authorization = "Bearer PASTE_THE_API_KEY" }
$b = '{"model":"demo","messages":[{"role":"user","content":"Write to alice@example.org, card 4111 1111 1111 1111"}]}'
(Invoke-RestMethod -Uri http://127.0.0.1:8080/v1/chat/completions -Method Post -ContentType "application/json" -Headers $h -Body $b).choices[0].message.content
```

The answer shows `[EMAIL_1]` and `[CREDIT_CARD_1]`: the provider never saw the real values. Send a request containing an API key (for example `AKIAIOSFODNN7EXAMPLE`) and it is refused with status 403 without reaching the provider. Then check the evidence:

```
go run ./cmd/verify-log -log demo-gw-audit.jsonl
```

What the proxy does not do yet is listed in [ADR 0010](docs/adr/0010-request-pipeline.md): provider responses are not filtered, there is no prompt-injection detector, streaming and tool calls are refused, and approval requests are blocked. Do not point it at real data in this state.

## Try the audit log

The audit log and its verifier already work on their own. This generates a sample log from the example policy, then verifies it (requires Go):

```
go run ./cmd/auditctl demo -dir demo-audit
go run ./cmd/verify-log -log demo-audit/audit.jsonl -checkpoints demo-audit/checkpoints.jsonl -pub demo-audit/audit-signing.pub
```

Now change one word in `demo-audit/audit.jsonl` (for example a `BLOCK` to `ALLOW`) and run the second command again: it reports the first altered line and exits with status 1.

What the verifier can and cannot prove: without a signed checkpoint it only shows the log is internally consistent. A complete rewrite, or removal of the newest entries, is detected only if a checkpoint published outside the host covers them, and the verifier tells you how many entries lie beyond the last checkpoint. See [ADR 0008](docs/adr/0008-audit-log-format-and-verification.md).

## Roadmap

| Version | Scope | Status |
| --- | --- | --- |
| v0.1 | Auth, policy engine, PII detection and redaction, chained and signed audit log, `verify-log` CLI, base tests | In progress: all parts exist and work together locally; still missing for v0.1: response audit, injection detector, deployment documentation |
| v0.2 | Response filtering, shadow mode, evaluation dataset, published benchmarks | Planned |
| v0.3 | External checkpoint anchoring, key rotation, extended multilingual detection | Planned |
| v1.0 | Tool gate, human approval, MCP integration, external security review | Planned |

## Repository layout

```
.
├── README.md
├── THREAT_MODEL.md
├── SECURITY.md
├── CONTRIBUTING.md
├── LICENSE
├── go.mod
├── policies.example.yaml
├── examples/
│   └── local/        Policy for trying the gateway with the mock provider
├── cmd/
│   ├── auditctl/     Signing keys, checkpoints, demonstration log
│   ├── gateway/      The proxy (serve) and client key creation
│   ├── mock-provider/ Fake provider for trying the gateway locally
│   └── verify-log/   Audit log verifier (needs no secret)
├── internal/
│   ├── audit/        Hash-chained, signed audit log (ADR 0002, 0008)
│   ├── auditcli/     Implementation of the audit commands
│   ├── auth/         Client API keys (fingerprints only)
│   ├── config/       Strict policy file loader (ADR 0007)
│   ├── detect/       Detectors, normalisation and redaction (ADR 0009)
│   ├── gateway/      Request pipeline of the proxy (ADR 0010)
│   └── policy/       Policy engine (pure function, ADR 0004)
├── docs/
│   └── adr/          Architecture Decision Records
└── .github/          Issue forms, PR template, CI, Dependabot
```

## Documentation

- [Threat model](THREAT_MODEL.md)
- [Architecture decision records](docs/adr/README.md)
- [Security policy and vulnerability reporting](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE).
