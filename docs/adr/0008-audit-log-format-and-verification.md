# ADR 0008: Audit log format and verification

- **Status:** Accepted
- **Date:** 2026-12-29
- **Refines:** [ADR 0002](0002-hash-chained-signed-audit-log.md), [ADR 0005](0005-no-sensitive-content-in-audit-log.md)

## Context
ADR 0002 chose a hash-chained log with signed checkpoints but left open the exact bytes that are hashed. A verifier written by someone else must reproduce them exactly, and an attacker must not be able to produce two different texts that mean the same entry. The log must also stay safe when fields are influenced by untrusted input (client names, correlation IDs).

## Decision
1. **Format.** One JSON object per line (JSON Lines), schema version 1. The canonical form is compact JSON in fixed field order with map keys sorted and no HTML escaping.
2. **Restricted text.** Every string in an entry is limited to printable ASCII without quotes or backslashes (identifiers such as rule IDs, entity types and the policy name are further limited to the token alphabet of ADR 0004). This makes the canonical encoding unambiguous across languages without a canonicalisation library, and prevents injection of structure into the log. A record with any other character is rejected at write time.
3. **Hash.** `hash = SHA-256("aigw-audit-entry-v1\n" + canonical entry without its hash field)`. The first entry's `prev_hash` is 64 zeros.
4. **Byte-exact verification.** The verifier decodes each line strictly (unknown fields and trailing data rejected), re-encodes it, and requires the result to equal the line. Reformatted, reordered or duplicate-key lines fail even if their content is the same. LF line endings only; a missing final newline is treated as a partial write.
5. **Checkpoints.** Stored in a separate file, one signed JSON line each: key ID, sequence number and hash of the covered entry, time, and an Ed25519 signature over `"aigw-audit-checkpoint-v1\n" + canonical body`. The domain prefixes stop a signature made for another purpose from being replayed. The key ID is the first 16 hex characters of the SHA-256 of the public key. Keys are PEM (PKCS #8 private, PKIX public), readable by OpenSSL.
6. **Verifier output states what is not covered.** `verify-log` reports how many entries lie after the last verified checkpoint, because those can still be removed or rewritten without detection.
7. **Writer.** Each append is validated, written as one line and flushed to disk (fsync) before the call returns. After any failed write the log refuses all further appends. Opening an existing log verifies it end to end and fails if it is damaged. One writer process per file.
8. **Two commands.** `verify-log` contains no signing code and needs no secret. `auditctl` creates keys, signs checkpoints and generates a demonstration log.

## Alternatives considered
- **Canonical JSON library (RFC 8785):** rejected. It adds a dependency, and restricting the character set achieves the same agreement between implementations.
- **Binary encodings (CBOR, protobuf):** rejected. Harder to inspect and diff, with no benefit at this scale.
- **Sign every entry:** rejected for v0.1. It needs the private key on the busiest path, which enlarges the damage of a host compromise; periodic checkpoints signed elsewhere give most of the value.
- **Merkle tree with inclusion proofs:** still deferred (see ADR 0002).
- **Checkpoints inside the log file:** rejected. They would live in the very file they protect and complicate the chain.

## Consequences
- **Positive:** modification, deletion, duplication, reordering, forged appends and reformatting are detected; any implementation can verify; the auditor needs only a public key.
- **Negative, stated plainly:** a consistent rewrite of the whole log, or removal of its newest entries, is **not** detected without a checkpoint published outside the host, and entries after the last checkpoint stay unprotected. Timestamps come from the gateway's clock and are not checked for monotonicity. If `auditctl checkpoint` runs on the gateway host, a compromised host can sign forged checkpoints. Opening a log costs time proportional to its size. A line is limited to 64 KiB.
- **Follow-up:** automatic periodic checkpoints and a documented external publication procedure; key rotation; log rotation into segments; wiring the log into the request path so that a failed append blocks the request (ADR 0001); a multi-process write lock if ever needed.
