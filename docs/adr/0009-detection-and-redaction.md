# ADR 0009: Detection and redaction

- **Status:** Accepted
- **Date:** 2026-12-31

## Context
`REDACT` is only meaningful if the gateway knows where the sensitive data is. Detection must resist the obvious ways of hiding a value (invisible characters, look-alike characters, encodings), must not damage legitimate text in other languages, and must not become a denial-of-service vector: it sits on the path of every request and runs on attacker-controlled input.

## Decision
1. **Validated patterns, not bare regular expressions.** Detectors check what a value must satisfy: the Luhn check and brand prefixes for payment cards, the mod-97 checksum and country length for IBANs, the check key for the French social security number (NIR), provider-specific prefixes and lengths for API keys, key-value context for generic secrets. Each finding has a score; a card-like number that passes Luhn but matches no known brand scores 0.6, so operators can set thresholds in the policy.
2. **Normalise before detecting.** Invisible characters are removed when they sit inside a value; fullwidth forms, other Unicode digits and spaces become ASCII; look-alike Cyrillic and Greek letters become Latin only inside words that already mix Latin and those letters. Ordinary Russian, Greek, Persian or emoji text is left unchanged.
3. **Redact the original, not the normalised copy.** The normaliser keeps a map from normalised bytes to original bytes. Only the spans of findings are replaced, by typed placeholders such as `[EMAIL_1]`; everything else is forwarded exactly as the user wrote it.
4. **Look inside encodings, within bounds.** Base64 (standard and URL-safe) and percent-encoded tokens are decoded and scanned, to a depth of two levels. If anything sensitive is found, the whole token is replaced. A very long token that starts like base64 text cannot be fully checked and is refused; one that starts like binary data (an embedded image) is let through.
5. **Every bound fails closed.** Input too large, invalid UTF-8, too many findings, or exhausted decoding budget return an error, and the caller must block the request (ADR 0001).
6. **Linear time only.** Detectors are hand-written scanners or Go regular expressions (RE2), which cannot backtrack catastrophically.
7. **Overlaps.** Duplicate findings and findings contained in a more confident one are dropped; partially overlapping findings are merged at redaction.

## Alternatives considered
- **NER or a Presidio-style service now:** better for names and addresses, but heavy, hard to bound in latency, and a second runtime (ADR 0003). Planned later as a separate service, with failure treated as `BLOCK`.
- **Regular expressions without validation:** simpler, but many false positives on ordinary numbers, which pushes operators to disable rules.
- **Forwarding the normalised text:** simpler to implement, but it silently rewrites the user's text (digits, letters, spaces). Rejected in favour of the offset map.
- **Full Unicode NFKC normalisation now:** more complete, but needs the `golang.org/x/text` module; deferred to its own change so the dependency is justified separately (ADR 0003).

## Consequences
- **Positive:** the main obfuscations are neutralised; legitimate multilingual text is untouched; detection quality is covered by tests that include false-positive checks, mutation checks and fuzzing; scanning an 8 KB text takes a few milliseconds on one core.
- **Negative, stated plainly:** detection is syntactic. A paraphrase, a spelled-out number, "alice at example dot org", or data described rather than written is not found. Coverage is limited to the formats implemented: phone numbers are recognised only in international form and the French national form, so national formats of other countries are missed; the IBAN lengths for several African countries were written from memory and must be checked against the registry; names and postal addresses are not detected. Look-alike mapping is partial and nesting stops at two levels; hex, rot13 and other encodings are not decoded. Findings are measured on a small synthetic corpus only.
- **Follow-up:** a larger labelled French and English corpus with published recall and false-positive rates; NFKC; more national phone and ID formats, including West African ones; NER as a separate service; wire the scanner into the proxy so that a scan error blocks the request.
