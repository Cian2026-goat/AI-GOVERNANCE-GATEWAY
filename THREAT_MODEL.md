# Threat Model

- **Status:** Draft v0.1 (design phase, nothing implemented yet)
- **Last updated:** 2026-12-19
- **Method:** asset and trust-boundary analysis with STRIDE categories

Every threat is linked to a control and to a test. A row marked *Planned* means the control and test are designed but not yet written. This table is the traceability backbone of the project: a control without a test, or a test without a threat, is a defect.

## 1. Scope

In scope: the gateway process, its policy file, its audit log, its signing keys, and the data it handles between clients and upstream LLM providers.

Out of scope: the LLM providers themselves, the client applications, the host operating system and network, and enterprise IAM. The gateway assumes it is deployed behind TLS and a hardened network perimeter.

## 2. Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | Request and response content | May contain PII, secrets, confidential documents |
| A2 | Upstream provider credentials | Allow spending and data access at the provider |
| A3 | Audit log | Evidence of what was decided and why |
| A4 | Log signing key | Compromise allows forged checkpoints |
| A5 | Policy file | Controls every decision; tampering disables protection |
| A6 | Client API credentials | Identify and authorise callers |
| A7 | Gateway availability | Fail-closed makes the gateway a single point of failure |

## 3. Actors

| Actor | Capability assumed |
| --- | --- |
| Malicious end user | Crafts prompts, attempts injection and encoding bypass |
| Contaminated content | Documents, web pages or tool output carrying indirect injection |
| Compromised client | Valid credentials, hostile behaviour, high request volume |
| Insider with log access | Can read or modify stored log files |
| Network attacker | Can observe or alter traffic outside TLS assumptions |
| Compromised gateway host | Full control of the process (see residual risks) |

## 4. Trust boundaries

1. **Client to gateway:** untrusted input. Authenticate and validate everything.
2. **Gateway to upstream provider:** data leaves the organisation. Only policy-approved content crosses, to allowlisted hosts.
3. **Gateway to log storage:** the log must be verifiable even if storage is later tampered with.
4. **Content sources inside a request** (user, retrieved document, tool output) carry different trust levels, even though the model sees them in one context.

## 5. Threats, controls and tests

| ID | Threat | STRIDE | Control | Test | Status |
| --- | --- | --- | --- | --- | --- |
| T1 | PII or secrets sent to the provider | Information disclosure | Validated detectors (cards, IBAN, NIR, email, phone, secrets) and redaction of the original text ([ADR 0009](docs/adr/0009-detection-and-redaction.md)); `BLOCK` on secrets by policy | `internal/detect` tests: positives, false-positive negatives, a small French and English corpus, mutation-checked; the check that nothing reaches a mock upstream needs the proxy | Detectors and redaction done; proxy wiring and larger evaluation corpus planned |
| T2 | Detection bypass by encoding (base64, homoglyphs, zero-width characters, fragmentation) | Information disclosure | Normalisation before detection and bounded decoding of base64 and percent-encoding ([ADR 0009](docs/adr/0009-detection-and-redaction.md)) | Variants of each value (invisible, fullwidth and Unicode digits, look-alike letters, base64 to two levels, percent-encoding) are still found; limits documented by tests | Core done; NFKC, wider confusables, more encodings and fragmentation across messages planned |
| T3 | Direct prompt injection | Tampering | Injection detection, policy `BLOCK` | Attack set by family, regression score tracked in CI | Planned |
| T4 | Indirect injection via documents or tool output | Tampering | Per-source trust labelling, stricter thresholds on untrusted sources | Untrusted-source payloads blocked at lower threshold | Planned |
| T5 | A filter or engine fails and traffic passes unchecked | Elevation of privilege | Fail-closed default ([ADR 0001](docs/adr/0001-fail-closed-by-default.md)) | Fault injection: kill each detector, request must be blocked | Planned |
| T6 | Oversized or abusive requests exhaust the service | Denial of service | Size and schema limits, rate limits, bounded timeouts | Over-limit and burst tests: rejected, service stays responsive | Planned |
| T7 | Log modified, deleted or reordered after the fact | Tampering, repudiation | Hash chain, byte-exact verification and signed checkpoints ([ADR 0002](docs/adr/0002-hash-chained-signed-audit-log.md), [ADR 0008](docs/adr/0008-audit-log-format-and-verification.md)) | `internal/audit` tests: edits, deletion, reordering, duplication, forged appends, non-canonical forms, partial writes, fuzzing; gaps without checkpoints documented by tests | Log and verifier done; proxy wiring and automatic checkpoints planned |
| T8 | Log leaks the sensitive data it should protect | Information disclosure | No content in log ([ADR 0005](docs/adr/0005-no-sensitive-content-in-audit-log.md)); entries have no content fields and strings are restricted ([ADR 0008](docs/adr/0008-audit-log-format-and-verification.md)) | Test that an input's text never appears in the log; scan of the log after the full suite once the proxy exists | Format done; full-suite scan planned |
| T9 | Request sent to an unauthorised host | Information disclosure | Egress allowlist | Request to a non-allowlisted host is refused | Planned |
| T10 | Unauthenticated or spoofed client | Spoofing | Mandatory authentication, per-client identity in every log entry | Missing or invalid credentials return 401 and are logged | Planned |
| T11 | Malformed, misspelt or ambiguous policy file weakens protection | Tampering | Strict loader: unknown and duplicate keys, wrong types, several documents, anchors and tags are rejected; start-up refuses an invalid file; failures always block ([ADR 0006](docs/adr/0006-default-decision-versus-failure-behaviour.md), [ADR 0007](docs/adr/0007-strict-policy-loading.md)) | Table of invalid files in `internal/config`, fuzzing of the loader, shipped example must load | Loader done; start-up wiring planned |
| T12 | Signing key stolen, forged checkpoints | Spoofing, tampering | Key kept out of the repo and image, key ID in each checkpoint, domain-separated signatures, verification with the public key only; rotation and external publication | Wrong-key, tampered and replayed-signature checkpoints are rejected; rotation test and publication procedure still to come | Signing and verification done; rotation and publication planned |
| T13 | Gateway availability lost because of fail-closed | Denial of service | Per-route failure policy, circuit breaker, shadow mode for rollout | Upstream outage test: documented behaviour per route | Planned |

## 6. Residual risks and known limitations

These risks are accepted or only partly mitigated. They are listed so that users can decide whether the gateway fits their context.

- **Semantic bypass.** Detection is heuristic. A novel phrasing, a paraphrased secret, or PII described rather than written can evade it. There is no 100 % guarantee.
- **Instruction/data separation.** The model receives all content in one context. The gateway can label and restrict, not enforce separation.
- **Tail truncation and full rewrite of the log.** A hash chain alone does not detect removal of the latest entries or a complete rebuild by someone holding the signing key. External publication of checkpoints is required to cover this.
- **Compromised gateway host.** An attacker controlling the process sees plaintext traffic and can sign forged entries. The gateway reduces blast radius (non-root, no secrets in image) but cannot defend against full host compromise.
- **Tool and action control.** In v1 the gateway sees tool-call requests in model output but does not execute tools. Real enforcement needs the gateway on the execution path, which is planned for v1.0.
- **Streaming responses.** Response filtering in streaming mode is deferred to v2 because incremental filtering conflicts with fail-closed semantics.
- **Language and format coverage.** Detection quality outside French and English is unmeasured and likely weaker. Phone numbers are recognised only in international form and the French national form; names and postal addresses are not detected; some IBAN lengths must still be checked against the registry (ADR 0009).
- **Syntactic detection.** A paraphrase, a spelled-out number, "alice at example dot org", or data that is described rather than written is not found. This is a limit of the approach, not a bug to be fixed by more patterns.

## 7. Maintenance

Update this file in the same pull request as any change that adds, removes or weakens a control. Reassess the model before each minor release.
