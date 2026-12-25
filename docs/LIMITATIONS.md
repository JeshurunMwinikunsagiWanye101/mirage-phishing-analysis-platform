# Limitations & Future Improvements — P10

- Offline string/metadata analysis only: no URL detonation, no live reputation feeds, no body-image/QR analysis — all deliberately out of scope for a safe lab.
- Trusted-domain lookalike checks use a small lab trusted set + Levenshtein ≤ 2; production systems need brand monitoring feeds.
- Auth results (SPF/DKIM/DMARC) are taken as recorded in the sample — the platform does not parse raw .eml files or verify signatures.
- Attachment assessment is filename/size metadata only (no sandboxing, by design).
- Single-node SQLite; minimal dashboard.
- Future: .eml parser for synthetic messages, header-diff visualisation, campaign clustering across samples, awareness quiz tracking.
