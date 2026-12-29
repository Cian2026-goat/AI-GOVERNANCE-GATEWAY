# ADR 0007: Strict policy loading and the YAML dependency

- **Status:** Accepted
- **Date:** 2026-12-25

## Context
`policies.yaml` decides what the gateway blocks, redacts and allows. A policy file that is silently misread is worse than one that is refused: a misspelt key, a number read as text, or a second YAML document that is ignored all produce a gateway that runs but does not apply what the operator wrote.

The Go standard library has no YAML parser, so loading the file requires a third-party dependency, which ADR 0003 allows only with a written justification.

While testing candidate libraries in strict mode, the chosen parser was found to coerce types silently: a quoted `"1"` is accepted where an integer is expected, `1.5` is truncated to `1`, and a second document in the same file is ignored without any error. A library's strict mode therefore cannot be relied on for these guarantees.

## Decision
1. **Parse into a generic tree, validate in our own code.** The library only turns text into a tree of strings, numbers, lists and mappings. All strictness rules are implemented in `internal/config`, are covered by tests, and do not depend on library behaviour. The parser can be replaced without changing the guarantees.
2. **Reject, never repair.** Unknown keys, duplicate keys, wrong types (no coercion: a string is not a number, `1.5` is not an integer), missing required fields, values out of range, several YAML documents, anchors, aliases, merge keys, explicit tags, invalid UTF-8, control characters, an empty file, and files over 1 MiB are all errors. All problems are reported together.
3. **No partial configuration.** `Parse` and `Load` return either a complete valid configuration or nil with an error.
4. **Failure behaviour cannot be relaxed.** `on_internal_error` accepts only `BLOCK` (ADR 0006).
5. **Record the policy digest.** The loader computes the SHA-256 of the exact file and stores it in the policy, so audit entries can cite the policy text that produced a decision.
6. **Dependency:** `github.com/goccy/go-yaml`, pinned in `go.mod` and `go.sum`. At the pinned version it has no transitive dependencies. Updates arrive through Dependabot pull requests that must pass the full test suite.

## Alternatives considered
- **`gopkg.in/yaml.v3`:** the most common choice. It could not be fetched in the environment where this decision was prototyped, so it was not evaluated. Because of decision 1, switching later is cheap.
- **JSON policy files using only the standard library:** zero new dependencies and a stricter format, but no comments, which operators need to document why a rule exists. Rejected for usability; a possible fallback if the dependency becomes a problem.
- **A hand-written parser for a YAML subset:** rejected. Parsers are a classic source of vulnerabilities, and writing one is a worse use of effort than constraining a library.
- **Rely on the library's strict mode alone:** rejected, see Context.

## Consequences
- **Positive:** misconfiguration fails loudly at start-up with line-level syntax errors and path-level validation errors; behaviour does not depend on parser quirks; the example policy is tested so documentation cannot drift.
- **Negative:** the loader is more code than a direct struct decode, and operators must write values exactly (for example `min_score: 0.8`, not `"0.8"`); one third-party dependency enters the supply chain.
- **Follow-up:** wire the loader into start-up so the process refuses to run on an invalid file; run `go mod verify` in CI; periodically re-run the type-coercion probes against new parser versions; consider rejecting `name` values that were not valid tokens in the audit schema.
