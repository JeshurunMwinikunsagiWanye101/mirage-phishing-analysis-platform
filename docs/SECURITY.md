# Security — Phishing Analysis Platform (P10)

## Safety model (by construction)
- **Synthetic data only.** Every sample is fabricated training material (`*.example` domains). No real mail, headers, or personal data.
- **No outbound action:** the platform never sends mail, never fetches URLs (no reputation-service calls; link analysis is string parsing only), never stores attachment payloads (filename/size metadata only), and contains no credential-harvesting pages or forms.
- No functional malicious content of any kind is included or executed.

## Application controls
- PBKDF2-HMAC-SHA256 password hashing (600k iterations); session tokens stored as digests.
- RBAC: analysts/admins create samples and notes; **any** authenticated user (including viewer) may file a user report — reporting must never be blocked by role.
- Input bounds (links ≤ 50, attachments ≤ 20, text length caps) with 422 on invalid data; parameterized SQL; HTML escaping.

## Awareness guidance (user-facing summary)
Check the real sender domain, distrust Reply-To changes and urgency, hover links before clicking, treat unexpected executable-style attachments as hostile, and report through the official flow instead of engaging. Full lessons: `GET /api/awareness`.
