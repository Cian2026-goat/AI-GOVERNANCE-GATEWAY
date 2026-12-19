# ADR 0002: Hash-chained, signed audit log

- **Status:** Accepted
- **Date:** 2026-12-19

## Context
Users must be able to prove who sent which request, which policy version applied, and what decision was taken, and to detect any later modification of that record. The log is stored on infrastructure that an insider or attacker may reach. A third-party auditor should be able to verify the log without holding any secret.

## Decision
Audit entries are written as JSON Lines. Each entry contains a sequence number, a timestamp, a correlation ID, the decision data, the SHA-256 hash of the previous entry, and its own hash computed over a canonical serialisation of the entry. Every N entries or T minutes the gateway writes a **checkpoint** signed with an **Ed25519** private key. The signature carries a key ID. Checkpoints are meant to be published outside the gateway host (separate repository, write-once storage, or timestamping service). A `verify-log` command recomputes hashes, checks sequence continuity and verifies checkpoint signatures using only the public key.

The log is described as **tamper-evident**, never as tamper-proof or unforgeable.

## Alternatives considered
- **HMAC chain only:** rejected. Verification requires the secret key, so an auditor must be trusted with it, and anyone holding it can rebuild the chain.
- **Plain database table with access controls:** rejected. Provides no cryptographic evidence if an administrator edits rows.
- **Merkle tree with inclusion proofs:** deferred. Useful for proving a single entry without sending the whole log, but heavier to implement. Candidate for a later ADR.
- **External blockchain or notarisation service for every entry:** rejected for v1. Cost, latency and operational complexity outweigh the benefit when periodic checkpoint publication gives most of the value.

## Consequences
- **Positive:** modification, deletion in the middle, and reordering are detected. Third parties verify with a public key only.
- **Negative:** removal of the most recent entries, or a full rebuild by someone holding the signing key, is only detectable if checkpoints were published externally. Key management and rotation become part of the system.
- **Follow-up:** define the canonical serialisation precisely, document key rotation, benchmark the cost of synchronous writes, and test mutation, deletion and reordering (threats T7 and T12).
