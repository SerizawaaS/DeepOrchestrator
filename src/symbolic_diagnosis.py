from __future__ import annotations
from pathlib import Path
import re
import pandas as pd
from preprocessing import RESULTS_DIR, detect_column


def repeated_threshold(n: int) -> int:
    return max(3, int(0.015 * n))


def main() -> None:
    input_path = RESULTS_DIR / "suspicious_flows.csv"
    df = pd.read_csv(input_path)

    src_col = detect_column(df, [r"source.*ip", r"src.*ip", r"source", r"src"])
    dst_col = detect_column(df, [r"dest.*ip", r"dst.*ip", r"destination", r"dest", r"dst"])
    proto_col = detect_column(df, [r"protocol", r"proto"])
    app_col = detect_column(df, [r"application", r"app", r"service"])

    repeated_sources = set()
    repeated_destinations = set()
    threshold = repeated_threshold(len(df))
    if src_col:
        repeated_sources = set(df[src_col].value_counts()[lambda s: s >= threshold].index.astype(str))
    if dst_col:
        repeated_destinations = set(df[dst_col].value_counts()[lambda s: s >= threshold].index.astype(str))

    diagnosis_rows = []
    for _, row in df.iterrows():
        rules: list[str] = []
        hypotheses: list[str] = []
        score = float(row.get("ensemble_score", 0.0))

        if score >= 0.85:
            rules.append("critical_anomaly_score")
            hypotheses.append("critical suspicious flow")
        elif score >= 0.70:
            rules.append("high_anomaly_score")
            hypotheses.append("high-risk suspicious flow")
        else:
            rules.append("ml_suspicious_score")
            hypotheses.append("suspicious behavior detected by ML")

        if src_col and str(row.get(src_col)) in repeated_sources:
            rules.append("repeated_suspicious_source")
            hypotheses.append("potential compromised/scanning source")
        if dst_col and str(row.get(dst_col)) in repeated_destinations:
            rules.append("repeated_suspicious_destination")
            hypotheses.append("potential targeted destination/service")
        if proto_col and str(row.get(proto_col, "")).upper() in {"ICMP", "UNKNOWN", "GRE"} and score >= 0.65:
            rules.append("unusual_or_sensitive_protocol")
            hypotheses.append("protocol behavior requiring investigation")
        if app_col and str(row.get(app_col, "")).lower() in {"ssh", "vpn", "unknown"} and score >= 0.65:
            rules.append("sensitive_application_with_high_score")
            hypotheses.append("sensitive service anomaly")

        diagnosis_rows.append((";".join(dict.fromkeys(rules)), "; ".join(dict.fromkeys(hypotheses))))

    df["diagnosis_rules"] = [r for r, _ in diagnosis_rows]
    df["diagnosis_hypotheses"] = [h for _, h in diagnosis_rows]

    out_csv = RESULTS_DIR / "diagnosed_anomalies.csv"
    out_md = RESULTS_DIR / "diagnosis_report.md"
    df.to_csv(out_csv, index=False)

    lines = ["# Symbolic Diagnosis Report\n\n"]
    lines.append("This report demonstrates a rule-based diagnostic layer on top of ML anomaly scores.\n\n")
    lines.append(f"Total suspicious flows analyzed: **{len(df)}**\n\n")
    if "ensemble_score" in df.columns:
        lines.append(f"Mean ensemble score: **{df['ensemble_score'].mean():.3f}**\n\n")
        lines.append(f"Max ensemble score: **{df['ensemble_score'].max():.3f}**\n\n")

    lines.append("## Triggered rules\n\n")
    exploded = df["diagnosis_rules"].str.split(";").explode()
    for rule, count in exploded.value_counts().head(12).items():
        lines.append(f"- `{rule}`: {count} flows\n")

    if src_col:
        lines.append("\n## Top suspicious sources\n\n")
        for src, count in df[src_col].value_counts().head(10).items():
            lines.append(f"- `{src}`: {count} suspicious flows\n")
    if dst_col:
        lines.append("\n## Top suspicious destinations\n\n")
        for dst, count in df[dst_col].value_counts().head(10).items():
            lines.append(f"- `{dst}`: {count} suspicious flows\n")

    lines.append("\n## Interpretation\n\n")
    lines.append("The symbolic layer converts raw anomaly scores into diagnostic hypotheses. ")
    lines.append("In a PhD-oriented extension, these rules can be migrated to OWL/SWRL, connected to topology knowledge, and orchestrated with additional detectors.\n")
    out_md.write_text("".join(lines), encoding="utf-8")
    print(f"Diagnosis CSV written to {out_csv}")
    print(f"Diagnosis report written to {out_md}")


if __name__ == "__main__":
    main()
