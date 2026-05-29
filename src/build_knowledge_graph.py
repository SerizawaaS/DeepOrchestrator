from __future__ import annotations
import argparse
import re
from pathlib import Path
import pandas as pd
from rdflib import Graph, Namespace, Literal, RDF, RDFS, XSD, OWL
from preprocessing import ROOT, RESULTS_DIR, detect_column

EX = Namespace("https://example.org/hybrid-ai-network-diagnosis#")


def safe_uri(value: object) -> str:
    s = str(value)[:120]
    s = re.sub(r"[^A-Za-z0-9_\-.]", "_", s)
    return s or "unknown"


def add_schema(g: Graph) -> None:
    classes = [
        "NetworkFlow", "SuspiciousFlow", "CriticalSuspiciousFlow", "Endpoint", "SourceEndpoint", "DestinationEndpoint",
        "Metric", "AnomalyScore", "Diagnosis", "PotentialCompromisedSource", "PotentialTargetedDestination",
    ]
    props = [
        "hasSource", "hasDestination", "hasProtocol", "hasApplication", "hasPort", "hasScore", "hasRank",
        "hasMetric", "metricName", "metricValue", "hasDiagnosis", "triggeredRule", "hasOriginalLabel",
    ]
    for cls in classes:
        g.add((EX[cls], RDF.type, OWL.Class))
    g.add((EX.SuspiciousFlow, RDFS.subClassOf, EX.NetworkFlow))
    g.add((EX.CriticalSuspiciousFlow, RDFS.subClassOf, EX.SuspiciousFlow))
    g.add((EX.SourceEndpoint, RDFS.subClassOf, EX.Endpoint))
    g.add((EX.DestinationEndpoint, RDFS.subClassOf, EX.Endpoint))
    for prop in props:
        g.add((EX[prop], RDF.type, RDF.Property))


def literal_float(value: object) -> Literal:
    try:
        return Literal(float(value), datatype=XSD.float)
    except Exception:
        return Literal(str(value))


def main() -> None:
    parser = argparse.ArgumentParser(description="Construit un Knowledge Graph RDF depuis un sous-ensemble de flux suspects pour garder SPARQL rapide.")
    parser.add_argument("--input", type=Path, default=None)
    parser.add_argument("--limit", type=int, default=200)
    args = parser.parse_args()

    input_path = args.input or RESULTS_DIR / "suspicious_flows.csv"
    out_path = RESULTS_DIR / "suspicious_flows.ttl"
    df = pd.read_csv(input_path).head(args.limit)

    src_col = detect_column(df, [r"source.*ip", r"src.*ip", r"source", r"src"])
    dst_col = detect_column(df, [r"dest.*ip", r"dst.*ip", r"destination", r"dest", r"dst"])
    proto_col = detect_column(df, [r"protocol", r"proto"])
    app_col = detect_column(df, [r"application", r"app", r"service"])
    src_port_col = detect_column(df, [r"source.*port", r"src.*port"])
    dst_port_col = detect_column(df, [r"dest.*port", r"dst.*port", r"destination.*port"])

    score_col = "ensemble_score" if "ensemble_score" in df.columns else detect_column(df, [r"score"])
    rank_col = "anomaly_rank" if "anomaly_rank" in df.columns else None

    g = Graph()
    g.bind("ex", EX)
    g.bind("rdf", RDF)
    g.bind("rdfs", RDFS)
    g.bind("owl", OWL)
    add_schema(g)

    excluded = {c for c in [score_col, rank_col, "is_anomaly", "iso_score", "lof_score"] if c}
    numeric_cols = [c for c in df.columns if pd.api.types.is_numeric_dtype(df[c]) and c not in excluded]
    numeric_cols = numeric_cols[:10]

    for i, row in df.iterrows():
        rank = int(row[rank_col]) if rank_col and pd.notna(row[rank_col]) else i + 1
        flow = EX[f"flow_{rank:06d}"]
        g.add((flow, RDF.type, EX.NetworkFlow))
        g.add((flow, RDF.type, EX.SuspiciousFlow))
        if score_col and pd.notna(row[score_col]) and float(row[score_col]) >= 0.85:
            g.add((flow, RDF.type, EX.CriticalSuspiciousFlow))

        if src_col and pd.notna(row[src_col]):
            src = EX[f"src_{safe_uri(row[src_col])}"]
            g.add((src, RDF.type, EX.SourceEndpoint))
            g.add((src, RDFS.label, Literal(str(row[src_col]))))
            g.add((flow, EX.hasSource, src))
        if dst_col and pd.notna(row[dst_col]):
            dst = EX[f"dst_{safe_uri(row[dst_col])}"]
            g.add((dst, RDF.type, EX.DestinationEndpoint))
            g.add((dst, RDFS.label, Literal(str(row[dst_col]))))
            g.add((flow, EX.hasDestination, dst))
        if proto_col and pd.notna(row[proto_col]):
            g.add((flow, EX.hasProtocol, Literal(str(row[proto_col]))))
        if app_col and pd.notna(row[app_col]):
            g.add((flow, EX.hasApplication, Literal(str(row[app_col]))))
        for col in [src_port_col, dst_port_col]:
            if col and pd.notna(row[col]):
                g.add((flow, EX.hasPort, Literal(str(row[col]))))
        if score_col and pd.notna(row[score_col]):
            g.add((flow, EX.hasScore, Literal(float(row[score_col]), datatype=XSD.float)))
        if rank_col and pd.notna(row[rank_col]):
            g.add((flow, EX.hasRank, Literal(int(row[rank_col]), datatype=XSD.integer)))
        if "original_label" in df.columns:
            g.add((flow, EX.hasOriginalLabel, Literal(str(row["original_label"]))))
        if "diagnosis_rules" in df.columns:
            for rule in str(row["diagnosis_rules"]).split(";"):
                if rule and rule != "nan":
                    g.add((flow, EX.triggeredRule, Literal(rule)))

        for col in numeric_cols:
            if pd.isna(row[col]):
                continue
            metric = EX[f"metric_{safe_uri(col)}_{rank:06d}"]
            g.add((metric, RDF.type, EX.Metric))
            g.add((metric, EX.metricName, Literal(str(col))))
            g.add((metric, EX.metricValue, literal_float(row[col])))
            g.add((flow, EX.hasMetric, metric))

    out_path.parent.mkdir(exist_ok=True)
    g.serialize(destination=out_path, format="turtle")
    print(f"Knowledge Graph written to {out_path}")
    print(f"Triples: {len(g)}")


if __name__ == "__main__":
    main()
