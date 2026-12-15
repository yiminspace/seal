# Security Policy

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories for `yiminspace/seal` rather than opening a public issue.

## Local Evidence Handling

`seal` intentionally records lossless command outputs, diffs, and artifacts locally in `~/.local/share/seal/`. Never publish raw SQLite databases, CAS blobs, or exported HTML archives containing secrets. Use `seal report --external` (with `--redact` or `SEAL_REDACT_TERMS`) when sharing summaries externally.
