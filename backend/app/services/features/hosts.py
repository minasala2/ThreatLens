"""Turn any URL-ish text into the one thing the URL model looks at: the hostname.

Why only the hostname? In PhiUSIIL every legitimate URL is "https://www.<domain>" with no path
and no query, while phishing URLs often have paths and only half use https. A model given the
whole URL learns "has a path or no https = phishing", which is a fact about how the dataset was
collected, not about phishing. Stripping the scheme, a leading "www." and everything after the
host removes those shortcuts for BOTH classes.

This module is shared by the cleaning recipe, the feature builder and (Phase 6) the scanner,
so the same text always becomes the same host.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

import tldextract

# The registered domain ('paypal.co.uk' for 'login.paypal.co.uk') comes from the Public Suffix
# List. suffix_list_urls=() -> never download it, use the copy bundled with tldextract (offline,
# same answer on every machine); cache_dir=None -> never write a cache into the home folder.
OFFLINE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def normalise_host(raw: object) -> str | None:
    """'HTTPS://WWW.PayPal.com.:443/login?x=1' -> 'paypal.com'. Returns None if there is no host.

    Steps: trim, add 'http://' if there is no scheme (so 'paypal.com/x' parses), take the
    hostname (urlsplit lower-cases it and drops user@ and :port), remove a trailing dot,
    convert international letters to punycode (xn--...), remove ONE leading 'www.'.
    """
    text = str(raw).strip() if raw is not None else ""
    if not text:
        return None
    if is_ip(text):
        # A bare IPv6 such as '2001:db8::1' would otherwise be read as host '2001' + port.
        # Matters because the feature extractor normalises an already-normalised host again.
        return text.lower()
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname
    except ValueError:  # e.g. a broken IPv6 literal "http://[::1"
        return None
    if not host:
        return None
    host = host.rstrip(".")
    if not host.isascii():
        # Same spelling a browser sends to DNS, so look-alike letters show up as 'xn--'.
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if host.startswith("www."):
        host = host[4:]
    if not host or " " in host:
        return None
    return host


def is_ip(host: str) -> bool:
    """True for an IPv4 or IPv6 address used as the host."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_valid_host(host: str | None) -> bool:
    """An IP address, or a name with at least one dot (rules out 'localhost' and junk)."""
    return bool(host) and (is_ip(host) or "." in host)


def split_host(host: str) -> tuple[str, str, str]:
    """('login.secure', 'paypal', 'co.uk') for 'login.secure.paypal.co.uk' (offline suffix list).

    An IP address has no suffix: ('', host, '').
    """
    if is_ip(host):
        return "", host, ""
    parts = OFFLINE_EXTRACTOR(host)
    return parts.subdomain, parts.domain, parts.suffix


def registered_domain_of_host(host: str) -> str:
    """'login.paypal.co.uk' -> 'paypal.co.uk'. IPs and unknown suffixes use the whole host."""
    if is_ip(host):
        return host
    return OFFLINE_EXTRACTOR(host).top_domain_under_public_suffix or host
