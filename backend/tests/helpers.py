"""Shared test data. The CIC-IDS2017 header is copied byte-for-byte from the real
GeneratedLabelledFlows Tuesday file: note the leading spaces and the duplicated
' Fwd Header Length' column, which the ingest must handle.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

CIC_HEADER = 'Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets,Total Length of Fwd Packets, Total Length of Bwd Packets, Fwd Packet Length Max, Fwd Packet Length Min, Fwd Packet Length Mean, Fwd Packet Length Std,Bwd Packet Length Max, Bwd Packet Length Min, Bwd Packet Length Mean, Bwd Packet Length Std,Flow Bytes/s, Flow Packets/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min,Fwd IAT Total, Fwd IAT Mean, Fwd IAT Std, Fwd IAT Max, Fwd IAT Min,Bwd IAT Total, Bwd IAT Mean, Bwd IAT Std, Bwd IAT Max, Bwd IAT Min,Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Length, Bwd Header Length,Fwd Packets/s, Bwd Packets/s, Min Packet Length, Max Packet Length, Packet Length Mean, Packet Length Std, Packet Length Variance,FIN Flag Count, SYN Flag Count, RST Flag Count, PSH Flag Count, ACK Flag Count, URG Flag Count, CWE Flag Count, ECE Flag Count, Down/Up Ratio, Average Packet Size, Avg Fwd Segment Size, Avg Bwd Segment Size, Fwd Header Length,Fwd Avg Bytes/Bulk, Fwd Avg Packets/Bulk, Fwd Avg Bulk Rate, Bwd Avg Bytes/Bulk, Bwd Avg Packets/Bulk,Bwd Avg Bulk Rate,Subflow Fwd Packets, Subflow Fwd Bytes, Subflow Bwd Packets, Subflow Bwd Bytes,Init_Win_bytes_forward, Init_Win_bytes_backward, act_data_pkt_fwd, min_seg_size_forward,Active Mean, Active Std, Active Max, Active Min,Idle Mean, Idle Std, Idle Max, Idle Min, Label'

CIC_COLUMNS = CIC_HEADER.split(",")


def cic_row(i: int, label: str, flow_bytes: str = "1000.5", timestamp: str = "4/7/2017 8:54") -> str:
    """One CIC-like row: identifiers as text, numeric features, a real CIC label."""
    values = []
    for col in CIC_COLUMNS:
        name = col.strip()
        if name == "Flow ID":
            values.append(f"192.168.10.5-192.168.10.{i % 250}-443-{40000 + i}-6")
        elif name == "Source IP":
            values.append("192.168.10.5")
        elif name == "Destination IP":
            values.append(f"192.168.10.{i % 250}")
        elif name == "Timestamp":
            values.append(timestamp)
        elif name == "Label":
            values.append(label)
        elif name == "Flow Bytes/s":
            values.append(flow_bytes)
        elif name in ("Flow Duration", "Total Fwd Packets"):
            values.append(str(10 + i))
        else:
            values.append(str(i % 7))
    return ",".join(values)


def write_cic_csv(path: Path, labels: list[str], encoding: str = "utf-8") -> Path:
    """CSV with the real header; row 1 has Infinity and row 2 NaN in 'Flow Bytes/s'."""
    lines = [CIC_HEADER]
    for i, label in enumerate(labels):
        flow_bytes = "Infinity" if i == 1 else ("NaN" if i == 2 else f"{1000 + i}.5")
        lines.append(cic_row(i, label, flow_bytes))
    path.parent.mkdir(parents=True, exist_ok=True)
    crlf = chr(13) + chr(10)  # Windows line endings, like the real CIC files
    path.write_bytes((crlf.join(lines) + crlf).encode(encoding))
    return path


def make_zip(entries: dict[str, bytes]) -> bytes:
    """A zip held in memory; entry names are used exactly as given (even '../evil.csv')."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()
