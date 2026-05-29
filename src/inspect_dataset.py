from __future__ import annotations
import argparse
from pathlib import Path
import pandas as pd
from preprocessing import ROOT, RESULTS_DIR, find_csv, infer_feature_config, write_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspecte un dataset de trafic réseau.")
    parser.add_argument("--data", type=Path, default=None, help="Chemin vers le CSV. Défaut: premier CSV non-sample dans data/.")
    parser.add_argument("--head", type=int, default=5)
    args = parser.parse_args()

    csv_path = args.data or find_csv(ROOT / "data")
    df = pd.read_csv(csv_path)
    config = infer_feature_config(df)
    write_config(config)

    RESULTS_DIR.mkdir(exist_ok=True)
    profile = RESULTS_DIR / "data_profile.md"

    lines = [
        "# Data Profile\n\n",
        f"CSV: `{csv_path}`\n\n",
        f"Shape: **{df.shape[0]} rows x {df.shape[1]} columns**\n\n",
        "## Columns and types\n\n",
    ]
    for col, dtype in df.dtypes.items():
        lines.append(f"- `{col}`: {dtype}, unique={df[col].nunique(dropna=True)}, missing={int(df[col].isna().sum())}\n")
    lines.append("\n## Inferred feature configuration\n\n")
    lines.append(f"- Numeric columns: {config.numeric_columns}\n")
    lines.append(f"- Categorical columns: {config.categorical_columns}\n")
    lines.append(f"- Metadata columns: {config.metadata_columns}\n")
    lines.append(f"- Label column: {config.label_column}\n")
    lines.append("\n## First rows\n\n")
    lines.append(df.head(args.head).to_markdown(index=False))
    lines.append("\n")
    profile.write_text("".join(lines), encoding="utf-8")

    print("=== DATASET INSPECTION ===")
    print(f"CSV: {csv_path}")
    print(f"Shape: {df.shape}")
    print("\nColumns:")
    print(df.columns.tolist())
    print("\nDtypes:")
    print(df.dtypes)
    print("\nMissing values:")
    print(df.isna().sum().sort_values(ascending=False).head(30))
    print("\nFirst rows:")
    print(df.head(args.head))
    print("\nInferred config:")
    print(config)
    print(f"\nProfile written to {profile}")


if __name__ == "__main__":
    main()
