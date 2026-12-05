"""Email features: the same numbers every time, and the phishing tricks are counted."""

from __future__ import annotations

from app.services.email_features import EMAIL_FEATURE_NAMES, extract_email_features, feature_vector

PHISH_HTML = """From: Support <support@paypal.example>
Subject: URGENT: Your account is suspended!!
Content-Type: text/html

<p>Verify your password now. <a href="http://192.168.4.7/login">www.paypal.com/secure</a></p>
<p><a href="https://attacker.example/x">Click here to confirm</a></p>
"""

PLAIN = """From: friend@example.com
Subject: Lunch on Friday?

Are we still meeting at 1pm? Let me know.
"""


def test_feature_order_is_fixed() -> None:
    f = extract_email_features(PLAIN)
    assert list(f.keys()) == list(EMAIL_FEATURE_NAMES)
    assert len(feature_vector(f)) == len(EMAIL_FEATURE_NAMES)


def test_plain_email_has_no_risk_signals() -> None:
    f = extract_email_features(PLAIN)
    assert f["num_links"] == 0
    assert f["pressure_word_count"] == 0
    assert f["exclamation_count"] == 0
    assert f["parse_error"] == 0


def test_phishing_email_signals_are_counted() -> None:
    f = extract_email_features(PHISH_HTML)
    assert f["has_html"] == 1
    assert f["num_ip_links"] == 1  # http://192.168.4.7/login
    assert f["num_http_links"] == 1
    assert f["num_links"] >= 2
    assert f["num_mismatched_links"] == 1  # shows paypal.com, goes to 192.168.4.7
    assert f["pressure_word_count"] >= 3  # urgent, suspended, verify, password, click here, confirm
    assert f["exclamation_count"] >= 2
    assert f["caps_word_ratio"] > 0


def test_same_input_gives_same_numbers() -> None:
    assert extract_email_features(PHISH_HTML) == extract_email_features(PHISH_HTML)


def test_risky_attachment_is_counted() -> None:
    raw = (
        "Subject: Invoice\nContent-Type: multipart/mixed; boundary=XX\n\n"
        "--XX\nContent-Type: text/plain\n\nSee attached.\n"
        "--XX\nContent-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="invoice.exe"\n'
        "Content-Transfer-Encoding: base64\n\nTVqQAAMAAAAEAAAA\n--XX--\n"
    )
    f = extract_email_features(raw)
    assert f["risky_attachment_count"] == 1


def test_non_text_input_does_not_crash() -> None:
    f = extract_email_features(None)
    assert f["parse_error"] == 1
    assert f["num_links"] == 0


def test_email_text_decodes_subject_and_hides_addresses() -> None:
    from app.services.email_features import email_text

    raw = "From: a@b.com\nSubject: =?utf-8?B?SGVsbG8gd29ybGQ=?=\n\nWrite to bob@example.org today."
    text = email_text(raw)
    assert "Hello world" in text
    assert "utf" not in text
    assert "example" not in text and "emailaddress" in text
