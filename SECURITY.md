# Security Policy

## Project status

This project is in a pre-alpha design phase and has no stable release. No version is currently considered production-ready or supported for security fixes.

| Version | Supported |
| --- | --- |
| `main` (unreleased) | Best effort |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Use GitHub's private reporting: go to the **Security** tab of this repository and choose **Report a vulnerability**. If that is unavailable, contact the maintainer at `[SECURITY CONTACT EMAIL]`.

Include, where possible: affected component, steps to reproduce, expected and actual behaviour, and the potential impact.

## What to expect

- Acknowledgement within 5 working days.
- An initial assessment within 15 working days.
- Coordinated disclosure: we ask that you give us a reasonable period to fix the issue before publishing details, and we will credit reporters who wish to be credited.

These are targets for a volunteer-maintained project, not contractual commitments.

## Scope

In scope: policy bypass, detection bypass with a reproducible payload, audit log integrity failures, fail-open behaviour, authentication or rate-limit bypass, secret leakage.

Out of scope: denial of service by raw network flooding, issues in third-party LLM providers, attacks requiring prior full compromise of the host, and the known limitations listed in [THREAT_MODEL.md](THREAT_MODEL.md).

## Handling secrets

Never include real credentials or real personal data in issues, pull requests, test fixtures or logs. Use synthetic data only.
