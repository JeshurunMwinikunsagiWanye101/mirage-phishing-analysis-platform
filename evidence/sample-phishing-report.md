# Phishing Analysis Report — Sample #2: [SYNTHETIC] Lookalike-domain credential lure

- From: YourBank Support Team <support@yourbank-login.example> | Reply-To: helpdesk@yourbank-login.example
- Auth results (sample headers): SPF=fail, DKIM=fail, DMARC=fail
- Subject: Urgent Action Required: Account Suspended
- Verdict: **LIKELY_PHISHING** (score 135)

## Indicators
- [30 pts] SPF_FAIL: SPF authentication failed for the sending domain.
- [20 pts] DKIM_FAIL: DKIM signature verification failed.
- [20 pts] DMARC_FAIL: DMARC alignment failed.
- [30 pts] LOOKALIKE_DOMAIN: Sender domain 'yourbank-login.example' resembles trusted 'yourbank.example'.
- [20 pts] LINK_MISMATCH: Link text points to yourbank.example but href host is yourbank-login.example (https://yourbank-login.example/signin).
- [15 pts] URGENCY_LANGUAGE: Urgency/coercion phrases present: ['account suspended', 'verify immediately', 'urgent action required'] (capped at 15 pts).

## Analyst notes
- analyst: Conclusion (demo): LIKELY_PHISHING — lookalike domain, auth failures, link mismatch, urgency language. Recommend user education + block sender domain in mail gateway. Synthetic sample; no real mail involved.

Analyst conclusion: document your determination (legitimate / suspicious / phishing) and recommended user action in a note. Synthetic sample — no real mail involved.
