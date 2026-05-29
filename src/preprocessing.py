from __future__ import annotations
from dataclasses import dataclass, asdict
from pathlib import Path
import json
import re
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
RESULTS_DIR = ROOT / "results"

LABEL_HINTS = ["label", "class", "target", "attack", "normal", "anomaly", "category"]
META_HINTS = ["ip", "address", "addr", "host", "timestamp", "date", "time"]
PREFERRED_META = ["source", "src", "destination", "dst", "ip", "protocol", "app", "service", "port", "timestamp", "time"]


@dataclass
class FeatureConfig:
    numeric_columns: list[str]
    categorical_columns: list[str]
    metadata_columns: list[str]
    label_column: str | None
    dropped_columns: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def find_csv(data_dir: Path = DATA_DIR) -> Path:
    files = sorted(data_dir.glob("*.csv"))
    if not files:
        raise FileNotFoundError("Aucun CSV trouvé dans data/. Place ton dataset Kaggle dans data/ ou lance src/generate_sample_data.py.")
    # Prefer a non-sample Kaggle file if present.
    non_sample = [p for p in files if "sample" not in p.name.lower()]
    return non_sample[0] if non_sample else files[0]


def load_dataset(path: Path | str | None = None, sample: int | None = None) -> pd.DataFrame:
    csv_path = Path(path) if path else find_csv()
    df = pd.read_csv(csv_path)
    if sample and len(df) > sample:
        df = df.sample(sample, random_state=42).reset_index(drop=True)
    return df


def looks_like_label(column_name: str, series: pd.Series) -> bool:
    name = column_name.lower()
    if not any(h in name for h in LABEL_HINTS):
        return False
    return series.nunique(dropna=True) <= 100


def infer_label_column(df: pd.DataFrame) -> str | None:
    for col in df.columns:
        if looks_like_label(str(col), df[col]):
            return str(col)
    return None


def infer_feature_config(df: pd.DataFrame, max_cat_cardinality: int = 60) -> FeatureConfig:
    label_col = infer_label_column(df)
    numeric_cols: list[str] = []
    categorical_cols: list[str] = []
    metadata_cols: list[str] = []
    dropped_cols: list[str] = []

    for col in df.columns:
        col = str(col)
        if col == label_col:
            continue
        s = df[col]
        lower = col.lower()

        # Timestamps/IPs/identifiers are metadata; ports remain numeric features.
        if any(h in lower for h in META_HINTS) and "port" not in lower:
            metadata_cols.append(col)
            continue

        numeric = pd.to_numeric(s, errors="coerce")
        numeric_ratio = numeric.notna().mean()
        if numeric_ratio > 0.85:
            numeric_cols.append(col)
            continue

        nunique = s.nunique(dropna=True)
        if 1 < nunique <= max_cat_cardinality:
            categorical_cols.append(col)
        elif nunique <= 1:
            dropped_cols.append(col)
        else:
            metadata_cols.append(col)

    # Recover useful low-cardinality metadata, e.g. protocol, app, service.
    for col in list(metadata_cols):
        lower = col.lower()
        if any(k in lower for k in ["protocol", "proto", "app", "service", "flag", "state"]):
            if df[col].nunique(dropna=True) <= max_cat_cardinality:
                categorical_cols.append(col)
                metadata_cols.remove(col)

    if not numeric_cols and not categorical_cols:
        raise ValueError("Aucune colonne exploitable détectée. Vérifie le CSV ou augmente max_cat_cardinality.")

    return FeatureConfig(numeric_cols, categorical_cols, metadata_cols, label_col, dropped_cols)


def _onehot() -> OneHotEncoder:
    try:
        return OneHotEncoder(handle_unknown="ignore", sparse_output=True, max_categories=40)
    except TypeError:  # scikit-learn < 1.2
        return OneHotEncoder(handle_unknown="ignore", sparse=True)


def build_preprocessor(config: FeatureConfig) -> ColumnTransformer:
    transformers = []
    if config.numeric_columns:
        num_pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ])
        transformers.append(("num", num_pipe, config.numeric_columns))
    if config.categorical_columns:
        cat_pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", _onehot()),
        ])
        transformers.append(("cat", cat_pipe, config.categorical_columns))
    return ColumnTransformer(transformers=transformers, remainder="drop")


def prepare_features(df: pd.DataFrame, config: FeatureConfig) -> pd.DataFrame:
    cols = config.numeric_columns + config.categorical_columns
    X = df[cols].copy()
    for col in config.numeric_columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")
    for col in config.categorical_columns:
        X[col] = X[col].astype("string")
    return X


def metadata_frame(df: pd.DataFrame, config: FeatureConfig, max_cols: int = 16) -> pd.DataFrame:
    candidates: list[str] = []
    for col in df.columns:
        low = str(col).lower()
        if any(p in low for p in PREFERRED_META):
            candidates.append(str(col))
    for col in config.metadata_columns:
        if col not in candidates:
            candidates.append(col)
    for col in config.categorical_columns:
        if col not in candidates and len(candidates) < max_cols:
            candidates.append(col)
    if not candidates:
        candidates = [str(c) for c in df.columns[:max_cols]]
    return df[candidates[:max_cols]].copy()


def detect_column(df: pd.DataFrame, patterns: list[str]) -> str | None:
    for col in df.columns:
        low = str(col).lower()
        if any(re.search(p, low) for p in patterns):
            return str(col)
    return None


def write_config(config: FeatureConfig, path: Path | None = None) -> None:
    path = path or RESULTS_DIR / "feature_config.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(config.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
