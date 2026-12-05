# Test fixtures: all secrets here are synthetic

The files under `os/` (fake machines) and `rules/` (rule cases) deliberately contain values that
**look** like secrets: API keys, GitHub tokens, Slack tokens, database URLs with passwords, a
PEM private-key header. The collector's detection rules must fire on them.

None of them are real or have ever been valid:

- Every value contains a marker such as `FAKE`, `TEST` or `EXAMPLE`. AWS uses its own documented
  example key, `AKIAIOSFODNN7EXAMPLE`.
- Token-shaped values don't pass the providers' checksums (e.g. GitHub's CRC32 suffix).
- In Rust source (`crates/agentlens-core/src/secrets.rs`), token prefixes are split with
  `concat!` so the full token-shaped string never appears literally.

If GitHub push protection or another secret scanner flags one of these, it is a false positive.
Allow that specific value through the push-protection UI. Don't disable scanning for the repo.
