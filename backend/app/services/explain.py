"""Why did the URL model give this score? Top-5 feature contributions in plain language.

XGBoost can split its own prediction into one number per feature (`pred_contribs=True`, the
TreeSHAP algorithm built into XGBoost, so the separate `shap` library is not needed):

    bias + contribution_1 + ... + contribution_n = the model's raw score (log-odds)
    sigmoid(raw score)                           = P(phishing), exactly what predict_proba says

A positive contribution pushes towards "phishing", a negative one towards "legitimate". The
numbers are in log-odds, so they ADD UP, which is why we can rank them. The bias is the
model's starting point before it looks at this host (roughly the training share of phishing).

Each feature then gets a sentence a non-technical person can read, with the real value in it.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

import numpy as np
import pandas as pd
import xgboost as xgb

from app.services.features.url import IP_TLD, NO_TLD, SUSPICIOUS_KEYWORDS

TOP_N = 5


def _plural(n: float, word: str) -> str:
    n = int(n)
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _ending(ctx: dict[str, Any]) -> str:
    tld = ctx.get("tld", "")
    if tld == IP_TLD:
        return "A bare IP address (no name ending)"
    if tld in (NO_TLD, "", None) or str(tld).startswith("<"):
        return "An address without a normal ending"
    return f"The ending '.{tld}'"


def _keywords(ctx: dict[str, Any]) -> str:
    found = [w for w in SUSPICIOUS_KEYWORDS if w in ctx.get("host", "")]
    return ", ".join(f"'{w}'" for w in found) or "none"


# Trees are not monotonic: an ordinary value (a 6-letter word) can still push the score up a
# little. So a sentence never claims a value is extreme. It states the FACT, then which way the
# model read it, and adds the "why phishers do this" HINT only when the value really is notable.
Fact = Callable[[float, dict[str, Any]], str]
Hint = Callable[[float, dict[str, Any]], str | None]
SENTENCES: dict[str, tuple[Fact, Hint]] = {
    "host_length": (
        lambda v, c: f"The address is {int(v)} characters long",
        lambda v, c: "long addresses can hide the real website name" if v >= 25 else None,
    ),
    "num_dots": (
        lambda v, c: f"The name before the ending has {_plural(v, 'dot')} ({int(v) + 1} parts)",
        lambda v, c: "extra parts can bury the real website name, as in paypal.com.check-account.xyz" if v >= 2 else None,
    ),
    "num_hyphens": (
        lambda v, c: "The address has no hyphens" if v == 0 else f"The address has {_plural(v, 'hyphen')}",
        lambda v, c: "fake login pages often glue words together, like secure-paypal-login" if v >= 1 else None,
    ),
    "num_digits": (
        lambda v, c: "The address contains no digits" if v == 0 else f"The address contains {_plural(v, 'digit')}",
        lambda v, c: "fake sites often put numbers in names (paypa1) or use random codes" if v >= 1 else None,
    ),
    "digit_ratio": (
        lambda v, c: f"{v * 100:.0f}% of the address is digits",
        lambda v, c: "that looks machine-generated" if v >= 0.3 else None,
    ),
    "subdomain_count": (
        lambda v, c: ("There is no extra part in front of the website name" if v == 0 else
                      f"There {'is' if v == 1 else 'are'} {_plural(v, 'extra part')} in front of the website name"),
        lambda v, c: "extra parts in front of a name can make a fake site look like a brand" if v >= 1 else None,
    ),
    "has_ip_host": (
        lambda v, c: "The address is a bare number (IP address) instead of a name" if v else "The address uses a name, not a bare IP number",
        lambda v, c: "real companies almost always use names" if v else None,
    ),
    "host_entropy": (
        lambda v, c: f"The letters score {v:.2f} on a randomness scale (random-looking names score about 3.8 or more)",
        lambda v, c: "it looks like an automatically generated name" if v >= 3.8 else None,
    ),
    "longest_label_length": (
        lambda v, c: f"The longest part of the address is {int(v)} characters",
        lambda v, c: "very long parts are common in generated or disguised names" if v >= 20 else None,
    ),
    "suspicious_keyword_count": (
        lambda v, c: ("The address contains no bait words like 'login', 'verify' or 'secure'" if v == 0 else
                      f"The address contains bait words: {_keywords(c)}"),
        lambda v, c: "such words are common on fake login pages" if v >= 1 else None,
    ),
    "is_punycode": (
        lambda v, c: "The address uses international letters (xn--)" if v else "The address uses plain letters only",
        lambda v, c: "look-alike international letters can imitate a brand name" if v else None,
    ),
}


def strength(contribution: float) -> str:
    """Words for the size of a log-odds contribution (1.0 log-odds ~ changes the odds 2.7x)."""
    size = abs(contribution)
    return "strong" if size >= 1.0 else "moderate" if size >= 0.3 else "slight"


def sentence(feature: str, value: float, raises: bool, ctx: dict[str, Any]) -> str:
    """One plain-language sentence: the fact, which way the model read it, and a hint if notable."""
    if feature == "tld_risk":  # the value itself is a training statistic, so say it directly
        effect = "raises" if raises else "lowers"
        return f"{_ending(ctx)}: {value * 100:.0f}% of training websites with this ending were phishing, which {effect} the risk."
    pair = SENTENCES.get(feature)
    if pair is None:  # a feature added later without a sentence: still show something honest
        return f"{feature} = {value:g}, which {'raises' if raises else 'lowers'} the risk."
    fact, hint = pair[0](value, ctx), pair[1](value, ctx)
    if not raises:
        return f"{fact}. In our training data this was more common on real websites."
    return f"{fact}. In our training data this was more common on phishing sites" + (f"; {hint}." if hint else ".")


def contributions(pipeline: Any, X: pd.DataFrame) -> tuple[np.ndarray, float] | None:
    """(per-feature log-odds contributions of the first row, bias), or None if not XGBoost.

    The row goes through the pipeline's own preprocessing (the imputer), exactly as in
    predict_proba, then the booster splits the raw score.
    """
    model = pipeline.steps[-1][1]
    if not hasattr(model, "get_booster"):
        return None
    prepared = pipeline[:-1].transform(X.astype("float32")) if len(pipeline.steps) > 1 else X.to_numpy("float32")
    booster = model.get_booster()
    matrix = xgb.DMatrix(np.asarray(prepared, dtype="float32"), feature_names=booster.feature_names)
    out = booster.predict(matrix, pred_contribs=True)[0]
    return out[:-1].astype(float), float(out[-1])


def explain(pipeline: Any, X: pd.DataFrame, ctx: dict[str, Any], top_n: int = TOP_N) -> dict[str, Any]:
    """Top-N reasons for row 0 of X (model column order). `ctx` carries host and tld for sentences."""
    split = contributions(pipeline, X)
    if split is None:
        name = type(pipeline.steps[-1][1]).__name__
        return {"available": False, "note": f"Explanations are only available for XGBoost models (active: {name}).",
                "bias": None, "reasons": []}
    values, bias = split
    order = np.argsort(-np.abs(values))[:top_n]
    reasons = []
    for i in order:
        feature, value, contrib = X.columns[i], float(X.iat[0, i]), float(values[i])
        raises = contrib > 0
        reasons.append({
            "feature": feature, "value": value, "contribution": round(contrib, 4),
            "direction": "phishing" if raises else "legitimate", "strength": strength(contrib),
            "sentence": sentence(feature, value, raises, ctx),
        })
    return {"available": True, "note": None, "bias": round(bias, 4),
            "raw_score": round(bias + float(values.sum()), 4), "reasons": reasons}


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))
