"""Email phishing features, computed from the raw text of one email (no network, no model).

`extract_email_features(text)` is the single definition used for training AND for scanning, so
an email always gets the same numbers. It never raises: a message that cannot be read returns
zeros with parse_error = 1.

What counts as phishing signal here (simple, explainable, testable):
- links that point to an IP address or use a plain http:// address;
- link text that shows one domain while the link goes to another (the classic trick);
- pressure words (urgent, verify, suspended, ...);
- exclamation marks and shouting (all-capitals words);
- attachments that are executable or macro-capable file types.
"""

from __future__ import annotations

import re
from email import message_from_string
from email.message import Message
from typing import Any

# Model inputs, in this exact order. A saved model stores this list and refuses other inputs.
EMAIL_FEATURE_NAMES: tuple[str, ...] = (
    "num_links",
    "num_ip_links",
    "num_http_links",
    "num_mismatched_links",
    "pressure_word_count",
    "exclamation_count",
    "caps_word_ratio",
    "risky_attachment_count",
    "has_html",
    "parse_error",
)

# Words that pressure the reader into acting now. Counted as "how many different ones appear".
PRESSURE_WORDS = (
    "urgent", "immediately", "suspend", "suspended", "verify", "confirm", "password", "locked",
    "expire", "expires", "expired", "unusual activity", "final notice", "act now", "limited time",
    "click here", "update your", "reset your", "account", "security alert", "refund", "invoice",
    "gift card", "wire transfer",
)

RISKY_ATTACHMENT = re.compile(r"\.(exe|scr|js|vbs|bat|cmd|ps1|jar|lnk|iso|img|docm|xlsm|pptm|zip\.exe)\b", re.I)
HREF = re.compile(r"""<a\s[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
TAGS = re.compile(r"<[^>]+>")
URL = re.compile(r"https?://[^\s<>\"']+", re.I)
IP_HOST = re.compile(r"^https?://(\d{1,3}\.){3}\d{1,3}([:/]|$)", re.I)
DOMAIN_IN_TEXT = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.I)


def _host(url: str) -> str:
    """'https://login.paypal.com/x' -> 'login.paypal.com'. Empty if it cannot be read."""
    match = re.match(r"^https?://([^/:?#\s]+)", url.strip(), re.I)
    return match.group(1).lower() if match else ""


def _registered(host: str) -> str:
    """The last two labels, a rough stand-in for the registered domain (no suffix list here)."""
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _body_parts(message: Message) -> tuple[str, str, list[str]]:
    """(plain text, html, attachment file names) from a parsed message."""
    plain: list[str] = []
    html: list[str] = []
    attachments: list[str] = []
    for part in message.walk():
        filename = part.get_filename()
        if filename:
            attachments.append(filename)
            continue
        if part.get_content_maintype() != "text":
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        (html if part.get_content_subtype() == "html" else plain).append(text)
    return "\n".join(plain), "\n".join(html), attachments


def extract_email_features(raw: object) -> dict[str, Any]:
    """All features of one email given as raw text (headers + body, or just a body)."""
    if not isinstance(raw, str):
        return _empty(parse_error=1)  # not text at all: say so, do not score it
    text = raw
    try:
        message = message_from_string(text)
        plain, html, attachments = _body_parts(message)
        subject = str(message.get("Subject", "") or "")
        if not plain and not html:
            plain = text  # a bare body with no MIME structure
    except Exception:  # noqa: BLE001 - odd input must not crash the scanner
        return _empty(parse_error=1)

    visible = TAGS.sub(" ", html) if html else ""
    body = f"{subject}\n{plain}\n{visible}"
    body_lower = body.lower()

    # Links: from the HTML anchors (text vs target) and from every URL in the text.
    links = [href for href, _ in HREF.findall(html)] + URL.findall(body)
    links = list(dict.fromkeys(links))  # keep each address once
    mismatched = 0
    for href, label in HREF.findall(html):
        shown = DOMAIN_IN_TEXT.search(TAGS.sub("", label))
        target = _host(href)
        if shown and target and _registered(shown.group(1).lower()) != _registered(target):
            mismatched += 1

    words = [w for w in re.findall(r"[A-Za-z]{3,}", body) if w.isupper()]
    word_count = len(re.findall(r"[A-Za-z]+", body)) or 1

    return {
        "num_links": len(links),
        "num_ip_links": sum(1 for u in links if IP_HOST.match(u)),
        "num_http_links": sum(1 for u in links if u.lower().startswith("http://")),
        "num_mismatched_links": mismatched,
        "pressure_word_count": sum(1 for w in PRESSURE_WORDS if w in body_lower),
        "exclamation_count": body.count("!"),
        "caps_word_ratio": round(len(words) / word_count, 6),
        "risky_attachment_count": sum(1 for name in attachments if RISKY_ATTACHMENT.search(name)),
        "has_html": int(bool(html)),
        "parse_error": 0,
    }


EMAIL_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")


def _decoded_subject(message: Message) -> str:
    """'=?utf-8?B?...?=' -> readable text, so the model sees words, not the encoding."""
    from email.header import decode_header, make_header

    raw_subject = str(message.get("Subject", "") or "")
    try:
        return str(make_header(decode_header(raw_subject)))
    except Exception:  # noqa: BLE001 - a broken header: keep it as it is
        return raw_subject


def email_text(raw: object) -> str:
    """The readable words of an email (subject, plain text, HTML with tags removed), for TF-IDF."""
    if not isinstance(raw, str):
        return ""
    try:
        message = message_from_string(raw)
        plain, html, _ = _body_parts(message)
        subject = _decoded_subject(message)
    except Exception:  # noqa: BLE001
        return ""
    if not plain and not html:
        plain = raw
    text = f"{subject}\n{plain}\n{TAGS.sub(' ', html)}"
    # Hide every email address: otherwise the model learns WHO wrote (a list, an anonymised
    # placeholder) instead of WHAT the email asks the reader to do.
    return EMAIL_ADDRESS.sub(" emailaddress ", text)


def _empty(parse_error: int) -> dict[str, Any]:
    out: dict[str, Any] = {name: 0 for name in EMAIL_FEATURE_NAMES}
    out["parse_error"] = parse_error
    return out


def feature_vector(features: dict[str, Any]) -> list[float]:
    """The features as a list, in EMAIL_FEATURE_NAMES order (what a model is trained and scored on)."""
    return [float(features[name]) for name in EMAIL_FEATURE_NAMES]
