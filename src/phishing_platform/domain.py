"""Offline phishing-indicator analysis over synthetic email samples.

The analyser ONLY inspects the metadata/text supplied by the caller. It
never fetches URLs, never contacts reputation services, and never handles
real mail. Attachments are assessed by filename metadata only — no sample
files exist in this lab.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

AUTH_RESULTS = {"pass", "fail", "softfail", "neutral", "none"}

TRUSTED_DOMAINS = {"yourbank.example", "umat.example.edu", "example.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"}
DANGEROUS_EXTENSIONS = {".exe", ".scr", ".js", ".vbs", ".iso", ".img", ".html", ".htm", ".bat", ".ps1", ".jar"}
URGENCY_PHRASES = [
    "account suspended", "verify immediately", "urgent action required",
    "confirm your password", "account will be closed", "act now",
    "failure to comply", "unusual sign-in detected",
]
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class DomainError(ValueError):
    pass


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (small inputs only)."""
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (0 if ca == cb else 1),
            ))
        previous = current
    return previous[-1]


def _domain_of(address: str) -> str:
    text = (address or "").strip().lower()
    if "@" in text:
        return text.rsplit("@", 1)[-1].strip("<> ")
    return text


def _host_of(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def _clean_auth(value: Any, field: str) -> str:
    cleaned = str(value or "none").strip().lower()
    if cleaned not in AUTH_RESULTS:
        raise DomainError(f"{field} must be one of {sorted(AUTH_RESULTS)}")
    return cleaned


def validate_sample(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate/normalise one synthetic email sample mapping."""
    from_address = str(raw.get("from_address", "")).strip()
    if from_address and not _EMAIL_RE.match(from_address):
        raise DomainError(f"Invalid from_address: {from_address!r}")
    reply_to = str(raw.get("reply_to", "")).strip()
    if reply_to and not _EMAIL_RE.match(reply_to):
        raise DomainError(f"Invalid reply_to: {reply_to!r}")
    links = raw.get("links") or []
    attachments = raw.get("attachments") or []
    if not isinstance(links, list) or len(links) > 50:
        raise DomainError("links must be a list of at most 50 entries")
    if not isinstance(attachments, list) or len(attachments) > 20:
        raise DomainError("attachments must be a list of at most 20 entries")
    clean_links = []
    for link in links:
        if not isinstance(link, dict):
            raise DomainError("each link must be an object {text, url}")
        clean_links.append({"text": str(link.get("text", ""))[:512],
                            "url": str(link.get("url", ""))[:1024]})
    clean_attachments = []
    for att in attachments:
        if not isinstance(att, dict):
            raise DomainError("each attachment must be an object {filename, size_bytes}")
        try:
            size = int(att.get("size_bytes", 0))
        except (TypeError, ValueError) as exc:
            raise DomainError("attachment size_bytes must be an integer") from exc
        if size < 0 or size > 100_000_000:
            raise DomainError("attachment size_bytes out of supported range")
        clean_attachments.append({"filename": str(att.get("filename", ""))[:256],
                                  "size_bytes": size})
    return {
        "label": str(raw.get("label", "untitled"))[:200],
        "from_address": from_address,
        "from_display": str(raw.get("from_display", ""))[:256],
        "reply_to": reply_to,
        "spf": _clean_auth(raw.get("spf"), "spf"),
        "dkim": _clean_auth(raw.get("dkim"), "dkim"),
        "dmarc": _clean_auth(raw.get("dmarc"), "dmarc"),
        "subject": str(raw.get("subject", ""))[:512],
        "body_text": str(raw.get("body_text", ""))[:8000],
        "links": clean_links,
        "attachments": clean_attachments,
    }


def verdict_for_score(score: int) -> str:
    if score >= 50:
        return "LIKELY_PHISHING"
    if score >= 25:
        return "SUSPICIOUS"
    return "LIKELY_LEGITIMATE"


def analyze_email(raw: dict[str, Any]) -> dict[str, Any]:
    """Score one synthetic sample; return score, verdict, and indicators."""
    sample = validate_sample(raw)
    indicators: list[dict[str, object]] = []

    def add(code: str, points: int, detail: str) -> None:
        indicators.append({"code": code, "points": points, "detail": detail})

    # Authentication results (as recorded in the sample headers)
    if sample["spf"] == "fail":
        add("SPF_FAIL", 30, "SPF authentication failed for the sending domain.")
    elif sample["spf"] in {"softfail", "none"}:
        add("SPF_WEAK", 10, f"SPF result is {sample['spf']} (no strong sender authentication).")
    if sample["dkim"] == "fail":
        add("DKIM_FAIL", 20, "DKIM signature verification failed.")
    elif sample["dkim"] == "none":
        add("DKIM_NONE", 5, "No DKIM signature present.")
    if sample["dmarc"] == "fail":
        add("DMARC_FAIL", 20, "DMARC alignment failed.")
    elif sample["dmarc"] == "none":
        add("DMARC_NONE", 5, "No DMARC policy result recorded.")

    from_domain = _domain_of(sample["from_address"])
    reply_domain = _domain_of(sample["reply_to"]) if sample["reply_to"] else ""
    if reply_domain and from_domain and reply_domain != from_domain:
        add("REPLY_TO_MISMATCH", 25,
            f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain}).")

    # Lookalike-domain detection against the lab's trusted set: trusted name
    # embedded in the first label (e.g. yourbank-login), substring, or edit
    # distance <= 2. Scoping to the first label avoids false positives from
    # generic TLD-like labels (e.g. supplier.example vs example.com).
    if from_domain and from_domain not in TRUSTED_DOMAINS:
        first_label = from_domain.split(".", 1)[0]
        for trusted in TRUSTED_DOMAINS:
            stem = trusted.split(".", 1)[0]
            if (trusted in from_domain or stem in first_label
                    or levenshtein(from_domain, trusted) <= 2):
                add("LOOKALIKE_DOMAIN", 30,
                    f"Sender domain '{from_domain}' resembles trusted '{trusted}'.")
                break

    for link in sample["links"]:
        url = link["url"]
        host = _host_of(url)
        text_host = _host_of(link["text"]) if ("." in link["text"] and " " not in link["text"]) else ""
        if text_host and host and text_host != host:
            add("LINK_MISMATCH", 20,
                f"Link text points to {text_host} but href host is {host} ({url}).")
        if host:
            try:
                ipaddress.ip_address(host)
                add("URL_IP_HOST", 15, f"Link uses a raw IP host ({host}) instead of a domain.")
            except ValueError:
                pass
            if host in SHORTENERS:
                add("SHORTENED_URL", 10, f"Link uses URL shortener {host}; destination is obscured.")
        if "@" in url.split("://", 1)[-1]:
            add("URL_AT_TRICK", 10, "URL contains '@', which can disguise the real host.")

    for att in sample["attachments"]:
        filename = att["filename"].lower()
        parts = filename.rsplit(".", 1)
        ext = f".{parts[1]}" if len(parts) == 2 else ""
        if ext in DANGEROUS_EXTENSIONS or (len(parts) == 3 and f".{parts[2]}" in DANGEROUS_EXTENSIONS):
            add("DANGEROUS_ATTACHMENT", 30,
                f"Attachment '{att['filename']}' has a dangerous executable/script extension (metadata only).")
        elif filename.count(".") >= 2:
            add("DOUBLE_EXTENSION", 10,
                f"Attachment '{att['filename']}' uses a double extension (metadata only).")

    combined_text = f"{sample['subject']} {sample['body_text']}".lower()
    urgency_hits = [phrase for phrase in URGENCY_PHRASES if phrase in combined_text]
    if urgency_hits:
        add("URGENCY_LANGUAGE", 15,
            f"Urgency/coercion phrases present: {urgency_hits[:3]} (capped at 15 pts).")

    score = sum(int(i["points"]) for i in indicators)
    return {"sample": sample, "risk_score": score,
            "verdict": verdict_for_score(score), "indicators": indicators}
