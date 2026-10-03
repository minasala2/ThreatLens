"""Type and preset detection (acceptance criterion: tests cover type detection)."""

import pandas as pd

from app.services.detect import detect_dataset
from app.services.ingest import normalise_columns
from tests.helpers import CIC_COLUMNS

CIC = normalise_columns(CIC_COLUMNS)  # what ingest produces from the real header
IDENTIFIERS = {"Flow ID", "Source IP", "Source Port", "Destination IP", "Timestamp"}


def test_real_cic_header_is_normalised() -> None:
    assert CIC[0] == "Flow ID" and CIC[1] == "Source IP"  # leading spaces removed
    assert "Fwd Header Length" in CIC and "Fwd Header Length.1" in CIC  # duplicate kept apart
    assert len(CIC) == len(set(CIC)) == 85


def test_cic_ids2017_generated_labelled_flows() -> None:
    d = detect_dataset(CIC)
    assert (d["type"], d["preset"], d["label_column"]) == ("network_flow", "cic-ids2017-generated", "Label")
    assert d["confidence"] == "high"


def test_cic_ids2017_machine_learning_csv_has_no_identifiers() -> None:
    cols = [c for c in CIC if c not in IDENTIFIERS and c != "Flow ID"]
    d = detect_dataset(cols)
    assert d["preset"] == "cic-ids2017-ml"


def test_cic_ddos2019_by_columns_and_by_labels() -> None:
    assert detect_dataset([*CIC, "SimillarHTTP", "Inbound"])["preset"] == "cic-ddos2019"
    sample = pd.DataFrame({"Label": ["DrDoS_DNS", "BENIGN"]})
    assert detect_dataset(CIC, sample)["preset"] == "cic-ddos2019"


def test_cse_cic_ids2018_abbreviated_names() -> None:
    cols = ["Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "Flow Byts/s", "Label"]
    d = detect_dataset(cols)
    assert (d["type"], d["preset"]) == ("network_flow", "cse-cic-ids2018")


def test_unsw_nb15_uses_attack_cat() -> None:
    cols = ["id", "dur", "proto", "service", "state", "spkts", "sbytes", "dbytes", "attack_cat", "label"]
    d = detect_dataset(cols)
    assert (d["preset"], d["label_column"]) == ("unsw-nb15", "attack_cat")


def test_phishing_url_list() -> None:
    sample = pd.DataFrame({"url": ["http://a.example/login", "https://b.test/"], "label": ["phishing", "legitimate"]})
    d = detect_dataset(["url", "label"], sample)
    assert (d["type"], d["preset"], d["label_column"]) == ("phishing_url", "phishing-url", "label")


def test_url_column_with_sentences_is_not_a_url_list() -> None:
    sample = pd.DataFrame({"url": ["this is not a link", "nor is this one"]})
    assert detect_dataset(["url"], sample)["type"] == "unknown"


def test_phishing_email_csv_and_eml_files() -> None:
    assert detect_dataset(["subject", "body", "label"])["type"] == "phishing_text"
    d = detect_dataset(["subject", "from", "to", "date", "body"], file_suffixes={".eml"})
    assert (d["type"], d["preset"]) == ("phishing_text", "phishing-email")


def test_unknown_layout_asks_the_user() -> None:
    d = detect_dataset(["a", "b", "c"])
    assert d["type"] == "unknown" and d["confidence"] == "low" and d["label_column"] is None
