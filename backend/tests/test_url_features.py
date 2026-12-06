"""Hostname features, TLD risk (train only) and the PhiUSIIL label mapping."""

import pandas as pd
import pytest

from app.services.cleaning.split import class_group_split
from app.services.cleaning.urls import map_label_values
from app.services.features.hosts import normalise_host, registered_domain_of_host
from app.services.features.tld_risk import apply_tld_risk, fit_tld_risk, fold_of, out_of_fold_tld_risk
from app.services.features.url import (
    FEATURE_NAMES,
    FORBIDDEN_URL_INPUTS,
    LEXICAL_FEATURES,
    extract_host_features,
    shannon_entropy,
)


# ----- normalisation: scheme, www, path, query never survive -------------------------------------
@pytest.mark.parametrize("raw, host", [
    ("https://www.PayPal.com/login?x=1#frag", "paypal.com"),
    ("http://paypal.com", "paypal.com"),
    ("paypal.com/some/path", "paypal.com"),            # no scheme
    ("  WWW.Example.ORG.  ", "example.org"),           # spaces, upper case, trailing dot
    ("http://user:pw@evil.com:8080/x", "evil.com"),    # user@ and port dropped
    ("https://www.www.example.com", "www.example.com"),  # only ONE leading www. is removed
    ("http://wwwexample.com", "wwwexample.com"),       # 'www' without a dot is part of the name
])
def test_normalise_host(raw, host) -> None:
    assert normalise_host(raw) == host


def test_https_www_and_http_give_the_same_host() -> None:
    """The PhiUSIIL shortcut: legitimate = https://www., phishing often not. After normalising,
    both spellings of the same site must be indistinguishable."""
    a = extract_host_features("https://www.example.com/")
    b = extract_host_features("http://example.com/login.php?id=7")
    assert a == b


# ----- the extractor (10+ cases) -------------------------------------------------------------------
def test_normal_url() -> None:
    f = extract_host_features("https://www.example.com/")
    assert f["host_length"] == len("example.com")
    assert f["num_dots"] == 1 and f["subdomain_count"] == 0
    assert f["tld"] == "com" and f["has_ip_host"] == 0 and f["parse_error"] == 0


def test_ip_host() -> None:
    f = extract_host_features("http://192.168.10.5/admin")
    assert f["has_ip_host"] == 1 and f["tld"] == "<ip>" and f["subdomain_count"] == 0
    assert f["num_digits"] == 9


def test_ipv6_host() -> None:
    f = extract_host_features("http://[2001:db8::1]:8080/x")
    assert f["has_ip_host"] == 1 and f["parse_error"] == 0


def test_punycode_and_lookalike_letters() -> None:
    assert extract_host_features("http://xn--pypal-4ve.com")["is_punycode"] == 1
    # Cyrillic 'а' in pаypal is converted to punycode, exactly as a browser would.
    cyrillic = extract_host_features("http://pаypal.com")
    assert cyrillic["is_punycode"] == 1 and cyrillic["parse_error"] == 0


def test_very_long_host() -> None:
    f = extract_host_features("http://" + "a" * 300 + ".com/")
    assert f["host_length"] == 304 and f["longest_label_length"] == 300
    assert f["host_entropy"] < 0.2  # almost one repeated character -> very low entropy


@pytest.mark.parametrize("bad", ["", "   ", None, "http://[::1", "http://", "has space.com"])
def test_malformed_input_never_crashes(bad) -> None:
    f = extract_host_features(bad)
    assert f["parse_error"] == 1 and f["tld"] == "<invalid>"
    assert all(f[name] == 0 for name in LEXICAL_FEATURES if name != "parse_error")


def test_no_scheme() -> None:
    assert extract_host_features("secure.example.co.uk/path") == extract_host_features("https://secure.example.co.uk")


def test_subdomains_and_multi_part_suffix() -> None:
    f = extract_host_features("https://a.b.example.co.uk")
    assert f["subdomain_count"] == 2 and f["tld"] == "co.uk"
    assert registered_domain_of_host("a.b.example.co.uk") == "example.co.uk"


def test_suspicious_keywords_counted_once_each() -> None:
    f = extract_host_features("secure-login-login.verify-account.example.com")
    assert f["suspicious_keyword_count"] == 4  # secure, login (once), verify, account


def test_digits_hyphens_and_ratio() -> None:
    f = extract_host_features("pay-pa1-2.com")
    assert f["num_hyphens"] == 2 and f["num_digits"] == 2
    assert f["digit_ratio"] == round(2 / len("pay-pa1-2.com"), 6)


def test_entropy() -> None:
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_same_input_gives_same_features() -> None:
    urls = ["https://www.example.com", "http://192.168.1.1/x", "xn--pypal-4ve.com", "", "a.b.c.web.app"]
    assert [extract_host_features(u) for u in urls] == [extract_host_features(u) for u in urls]


def test_no_forbidden_inputs_in_feature_names() -> None:
    assert not set(FEATURE_NAMES) & FORBIDDEN_URL_INPUTS
    assert not {"uses_https", "path_length", "query_length", "url_length"} & set(FEATURE_NAMES)


# ----- TLD risk: fitted on train only --------------------------------------------------------------
def _toy_train() -> pd.DataFrame:
    rows = [("com", False, f"site{i}.com") for i in range(60)] + [("com", True, f"bad{i}.com") for i in range(20)]
    rows += [("xyz", True, f"x{i}.xyz") for i in range(18)] + [("xyz", False, "ok.xyz"), ("xyz", False, "ok2.xyz")]
    return pd.DataFrame(rows, columns=["tld", "phish", "domain"])


def test_tld_risk_smoothing_and_unseen_tld() -> None:
    train = _toy_train()
    model = fit_tld_risk(train["tld"], train["phish"], smoothing=10)
    prior = 38 / 100
    assert model["prior"] == pytest.approx(prior)
    assert model["table"]["xyz"] == pytest.approx((18 + 10 * prior) / (20 + 10), abs=1e-6)
    assert apply_tld_risk(pd.Series(["never-seen"]), model)[0] == pytest.approx(prior)


def test_tld_risk_ignores_test_labels() -> None:
    """The table is a function of the training rows only: changing the test rows changes nothing."""
    train = _toy_train()
    model = fit_tld_risk(train["tld"], train["phish"])
    test_a = pd.Series(["com", "xyz", "top"])
    test_b = pd.Series(["xyz", "xyz", "xyz", "top"])  # different test rows/labels, same table
    assert fit_tld_risk(train["tld"], train["phish"]) == model
    assert apply_tld_risk(test_a, model)[1] == apply_tld_risk(test_b, model)[0] == model["table"]["xyz"]
    assert sum(model["rows"].values()) == len(train)


def test_out_of_fold_rows_never_see_their_own_label() -> None:
    """A TLD seen in only one training domain gets the PRIOR of the other folds, not its own label."""
    train = pd.concat([_toy_train(), pd.DataFrame([("zzz", True, "only.zzz")], columns=["tld", "phish", "domain"])],
                      ignore_index=True)
    oof = out_of_fold_tld_risk(train["tld"], train["phish"], train["domain"])
    in_sample = apply_tld_risk(train["tld"], fit_tld_risk(train["tld"], train["phish"]))
    row = train.index[train["tld"] == "zzz"][0]
    folds = fold_of(train["domain"])
    others = folds != folds[row]
    assert oof[row] == pytest.approx(train["phish"][others].mean(), abs=1e-6)  # prior of the other folds
    assert in_sample[row] > oof[row]  # the in-sample value is pulled towards its own label
    assert (oof == out_of_fold_tld_risk(train["tld"], train["phish"], train["domain"])).all()  # deterministic


# ----- PhiUSIIL label mapping and the per-class group split ------------------------------------------
def test_phiusiil_label_map_one_is_legitimate() -> None:
    mapped = map_label_values(pd.Series([1, 0, 1], dtype="int8"), {"1": "legitimate", "0": "phishing"})
    assert mapped.tolist() == ["legitimate", "phishing", "legitimate"]


def test_unknown_label_value_stops_instead_of_dropping() -> None:
    with pytest.raises(ValueError, match="not in the recipe's label map"):
        map_label_values(pd.Series([1, 0, 2]), {"1": "legitimate", "0": "phishing"})


def test_class_group_split_keeps_class_mix_and_groups_whole() -> None:
    # One huge phishing group (like web.app) plus many small groups.
    groups = ["web.app"] * 300 + [f"p{i}.com" for i in range(700)] + [f"l{i}.com" for i in range(1500)]
    classes = ["phishing"] * 1000 + ["legitimate"] * 1500
    g, c = pd.Series(groups), pd.Series(classes)
    is_train = class_group_split(g, c, 0.7, seed=42)
    frame = pd.DataFrame({"g": groups, "c": classes, "train": is_train})
    assert frame.groupby("g")["train"].nunique().max() == 1  # every group wholly on one side
    share = frame.groupby("train")["c"].apply(lambda s: (s == "phishing").mean())
    assert abs(share[True] - share[False]) < 0.02  # a 300-row group must not tilt the mix
    assert (is_train == class_group_split(g, c, 0.7, seed=42)).all()


def test_old_models_get_the_num_dots_they_were_trained_with() -> None:
    """host-v1 counted every dot; host-v2 only the dots before the public suffix."""
    assert extract_host_features("https://univsul.edu.iq/", "host-v1")["num_dots"] == 2
    assert extract_host_features("https://univsul.edu.iq/", "host-v2")["num_dots"] == 0
    assert extract_host_features("https://univsul.edu.iq/")["num_dots"] == 2  # default = host-v1 again


def test_unknown_extractor_is_refused() -> None:
    import pytest

    with pytest.raises(ValueError):
        extract_host_features("example.com", "host-v9")
