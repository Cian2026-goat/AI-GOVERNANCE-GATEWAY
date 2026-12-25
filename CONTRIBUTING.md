# Contributing

Thank you for your interest. The project is in an early design phase, so the most valuable contributions right now are review and discussion.

## Ways to help

- Review the [threat model](THREAT_MODEL.md) and point out missing threats.
- Challenge or extend a decision in [docs/adr](docs/adr/README.md).
- Contribute adversarial test cases (prompt injections, encoding bypasses, PII formats), using **synthetic data only**.

## Ground rules

- **Synthetic data only.** Never commit real personal data, credentials or private documents.
- **Security issues** go through [SECURITY.md](SECURITY.md), not public issues.
- **Significant decisions need an ADR.** If a change affects architecture, security guarantees or a public interface, add an ADR (copy the template in `docs/adr/README.md`) in the same pull request.
- **Every control maps to a test.** A new security control must be referenced in `THREAT_MODEL.md` and covered by at least one test.
- **Honest claims.** Documentation must state limitations. Avoid absolute wording such as "secure", "unbreakable" or "tamper-proof".

## Workflow

1. Open an issue to discuss non-trivial changes.
2. Fork, create a branch from `main`, make focused commits.
3. Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
4. Open a pull request describing the change and the threat or requirement it relates to.

## Development

The gateway is written in Go ([ADR 0003](docs/adr/0003-implementation-language.md)). You need a recent stable Go toolchain.

```
gofmt -l .              # must print nothing
go vet ./...
go test -race ./...
```

Keep the standard library as the default. A new third-party dependency needs a short justification in the pull request, because each one enlarges the supply chain of a security tool.
