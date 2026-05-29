from __future__ import annotations

from dataclasses import dataclass, asdict
from pathlib import Path
import argparse
import json
from typing import Any

import pandas as pd
from preprocessing import ROOT, RESULTS_DIR, load_dataset, infer_label_column


@dataclass
class Context:
    data_size: int
    feature_count: int
    need_explainability: bool
    latency_constraint: str  # low, medium, high
    criticality: str  # low, medium, high
    uncertainty: str  # low, medium, high
    has_labels: bool
    sparql_subset_size: int


ORCHESTRATION_RULES: list[dict[str, str]] = [
    {
        "id": "R1",
        "condition": "no label column detected",
        "action": "activate unsupervised anomaly detection and do not report supervised metrics such as F1 or ROC-AUC",
    },
    {
        "id": "R2",
        "condition": "label column detected",
        "action": "activate supervised classification: BENIGN=0, ATTACK=1, train/test split, cross-validation, hyperparameter search and final metrics",
    },
    {
        "id": "R3",
        "condition": "supervised labels are imbalanced",
        "action": "use stratified split, class weights and robust metrics: balanced accuracy, F1, MCC, ROC-AUC and average precision",
    },
    {
        "id": "R4",
        "condition": "scientific validation required",
        "action": "run cross-validation and hyperparameter search only on the training set; keep the test set for final evaluation",
    },
    {
        "id": "R5",
        "condition": "model robustness required",
        "action": "compare at least Random Forest and Extra Trees before selecting the preferred supervised model",
    },
    {
        "id": "R6",
        "condition": "latency constraint or SPARQL graph too large",
        "action": "limit RDF/SPARQL to a reproducible subset of priority flows",
    },
    {
        "id": "R7",
        "condition": "explainability required",
        "action": "apply symbolic rules, build RDF triples and run SPARQL queries or equivalent aggregations",
    },
    {
        "id": "R8",
        "condition": "criticality is high",
        "action": "prioritize flows with high anomaly score, high attack probability, repeated source/destination or multiple triggered rules",
    },
]


def choose_strategy(ctx: Context) -> list[str]:
    strategy: list[str] = ["inspect_dataset", "preprocessing"]

    # Unsupervised branch: always useful because it can operate without labels.
    if ctx.latency_constraint == "low":
        strategy += ["isolation_forest_fast", "lightweight_symbolic_rules"]
    elif ctx.data_size >= 10000:
        strategy += ["isolation_forest", "local_outlier_factor_validation", "score_fusion"]
    else:
        strategy += ["isolation_forest", "rule_based_sanity_checks"]

    if ctx.uncertainty in {"medium", "high"} or ctx.criticality == "high":
        strategy += ["multi_detector_score_fusion"]

    # Supervised branch: activated only when labels exist.
    if ctx.has_labels:
        strategy += [
            "supervised_binary_target_BENIGN_vs_ATTACK",
            "stratified_train_test_split_75_25",
            "random_forest_classifier",
            "extra_trees_classifier",
            "cross_validation_on_train_set",
            "hyperparameter_search_on_train_set",
            "final_test_metrics",
            "supervised_feature_importance",
        ]
    else:
        strategy += ["skip_supervised_metrics_no_ground_truth"]

    # Explanation and semantic layer.
    if ctx.need_explainability:
        strategy += [
            "symbolic_diagnosis_rules",
            "knowledge_graph_enrichment",
            f"sparql_priority_subset_top_{ctx.sparql_subset_size}",
            "sparql_diagnosis",
            "human_readable_rule_report",
        ]

    if ctx.criticality == "high":
        strategy += [
            "critical_flow_prioritization",
            "endpoint_aggregation",
            "combine_anomaly_score_and_attack_probability",
            "human_review_queue",
        ]

    return list(dict.fromkeys(strategy))


def active_rules(ctx: Context) -> list[dict[str, str]]:
    selected: list[dict[str, str]] = []
    for rule in ORCHESTRATION_RULES:
        rid = rule["id"]
        if rid == "R1" and not ctx.has_labels:
            selected.append(rule)
        elif rid in {"R2", "R3", "R4", "R5"} and ctx.has_labels:
            selected.append(rule)
        elif rid == "R6" and (ctx.latency_constraint == "low" or ctx.sparql_subset_size < ctx.data_size):
            selected.append(rule)
        elif rid == "R7" and ctx.need_explainability:
            selected.append(rule)
        elif rid == "R8" and ctx.criticality == "high":
            selected.append(rule)
    return selected


def build_context(df: pd.DataFrame, scenario: str, sparql_subset_size: int) -> Context:
    has_labels = infer_label_column(df) is not None
    settings = {
        "fast": dict(need_explainability=False, latency_constraint="low", criticality="low", uncertainty="low"),
        "explainable": dict(need_explainability=True, latency_constraint="medium", criticality="medium", uncertainty="medium"),
        "critical": dict(need_explainability=True, latency_constraint="medium", criticality="high", uncertainty="high"),
    }[scenario]
    return Context(
        data_size=len(df),
        feature_count=len(df.columns),
        has_labels=has_labels,
        sparql_subset_size=sparql_subset_size,
        **settings,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Demonstration d'orchestration de methodes heterogenes.")
    parser.add_argument("--data", type=Path, default=None)
    parser.add_argument("--scenario", choices=["fast", "explainable", "critical"], default="critical")
    parser.add_argument("--sparql-subset-size", type=int, default=500, help="Nombre maximal de flux prioritaires convertis dans le sous-graphe RDF/SPARQL.")
    args = parser.parse_args()

    df = load_dataset(args.data)
    ctx = build_context(df, args.scenario, args.sparql_subset_size)
    strategy = choose_strategy(ctx)

    report: dict[str, Any] = {
        "scenario": args.scenario,
        "context": asdict(ctx),
        "selected_strategy": strategy,
        "active_rules": active_rules(ctx),
        "dataset_sources": {
            "unsupervised": "Kaggle Network Traffic Dataset - Ravikumar Gattu: output1.csv and Midterm_53_group.csv",
            "supervised": "CIC-IDS2017: labeled BENIGN/ATTACK flows"
        },
        "supervised_branch": {
            "enabled": ctx.has_labels,
            "models": ["RandomForestClassifier", "ExtraTreesClassifier"] if ctx.has_labels else [],
            "evaluation": [
                "stratified train/test split 75/25",
                "3-fold cross-validation on train",
                "hyperparameter search on train",
                "final metrics on untouched test set",
            ] if ctx.has_labels else [],
        },
        "sparql_policy": {
            "use_subset": ctx.sparql_subset_size < ctx.data_size,
            "subset_size": ctx.sparql_subset_size,
            "priority_criteria": [
                "highest anomaly score",
                "highest supervised attack probability when available",
                "repeated source",
                "repeated destination",
                "multiple symbolic rules triggered",
            ],
        },
        "interpretation": (
            "The orchestration layer selects unsupervised, supervised, symbolic and semantic methods "
            "according to labels, latency, explainability, uncertainty, criticality and graph size."
        ),
    }
    RESULTS_DIR.mkdir(exist_ok=True)
    out = RESULTS_DIR / "orchestration_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
