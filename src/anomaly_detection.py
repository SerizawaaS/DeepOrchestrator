from __future__ import annotations
import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.pipeline import Pipeline
from preprocessing import ROOT, RESULTS_DIR, load_dataset, infer_feature_config, build_preprocessor, prepare_features, metadata_frame, write_config


def minmax(values: np.ndarray) -> np.ndarray:
    arr = np.asarray(values, dtype=float)
    lo = np.nanmin(arr)
    hi = np.nanmax(arr)
    if hi - lo < 1e-12:
        return np.zeros_like(arr)
    return (arr - lo) / (hi - lo)


def normal_like(s: pd.Series) -> pd.Series:
    text = s.astype(str).str.lower().str.strip()
    return text.isin(["0", "normal", "benign", "false", "no", "none"])


def main() -> None:
    parser = argparse.ArgumentParser(description="Détection d'anomalies réseau avec Isolation Forest + LOF.")
    parser.add_argument("--data", type=Path, default=None)
    parser.add_argument("--sample", type=int, default=50000)
    parser.add_argument("--contamination", type=float, default=0.05)
    parser.add_argument("--top", type=int, default=500, help="Nombre max de flux suspects exportés.")
    args = parser.parse_args()

    RESULTS_DIR.mkdir(exist_ok=True)
    df = load_dataset(args.data, sample=args.sample)
    config = infer_feature_config(df)
    write_config(config)

    X = prepare_features(df, config)
    preprocessor = build_preprocessor(config)
    Xp = preprocessor.fit_transform(X)

    iso = IsolationForest(n_estimators=250, contamination=args.contamination, random_state=42, n_jobs=-1)
    iso_pred = iso.fit_predict(Xp)
    iso_score = minmax(-iso.score_samples(Xp))

    n_neighbors = min(35, max(5, len(df) // 200))
    lof = LocalOutlierFactor(n_neighbors=n_neighbors, contamination=args.contamination)
    lof_pred = lof.fit_predict(Xp)
    lof_score = minmax(-lof.negative_outlier_factor_)

    ensemble_score = 0.65 * iso_score + 0.35 * lof_score
    threshold = float(np.quantile(ensemble_score, 1 - args.contamination))
    is_anomaly = ensemble_score >= threshold

    out = metadata_frame(df, config)
    for col in config.numeric_columns[:12]:
        out[col] = pd.to_numeric(df[col], errors="coerce")
    out["iso_score"] = iso_score
    out["lof_score"] = lof_score
    out["ensemble_score"] = ensemble_score
    out["is_anomaly"] = is_anomaly.astype(int)
    out["anomaly_rank"] = pd.Series(ensemble_score).rank(ascending=False, method="first").astype(int)

    evaluation: dict[str, object] = {}
    if config.label_column:
        label = df[config.label_column]
        y_true = (~normal_like(label)).astype(int).to_numpy()
        out["original_label"] = label.astype(str).values
        try:
            evaluation["roc_auc_vs_original_label"] = float(roc_auc_score(y_true, ensemble_score))
        except Exception:
            evaluation["roc_auc_vs_original_label"] = None
        evaluation["classification_report_thresholded"] = classification_report(y_true, is_anomaly.astype(int), output_dict=True, zero_division=0)

    all_path = RESULTS_DIR / "anomaly_scores.csv"
    suspicious_path = RESULTS_DIR / "suspicious_flows.csv"
    out.sort_values("anomaly_rank").to_csv(all_path, index=False)
    out[out["is_anomaly"] == 1].sort_values("anomaly_rank").head(args.top).to_csv(suspicious_path, index=False)

    model = Pipeline([("preprocessor", preprocessor), ("model", iso)])
    joblib.dump(model, RESULTS_DIR / "isolation_forest_pipeline.joblib")

    summary = {
        "rows_used": int(len(df)),
        "features_used": {"numeric": config.numeric_columns, "categorical": config.categorical_columns},
        "metadata_columns": config.metadata_columns,
        "label_column": config.label_column,
        "contamination": args.contamination,
        "threshold": threshold,
        "anomalies_detected": int(is_anomaly.sum()),
        "lof_neighbors": n_neighbors,
        "evaluation_if_label_present": evaluation,
        "outputs": [str(all_path), str(suspicious_path)],
    }
    (RESULTS_DIR / "ml_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
