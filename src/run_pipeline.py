from __future__ import annotations
import argparse
import subprocess
import sys
from pathlib import Path
from preprocessing import ROOT


def run(cmd: list[str]) -> None:
    print("\n$ " + " ".join(cmd))
    subprocess.run(cmd, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Lance le pipeline complet DeepOrchestrator.")
    parser.add_argument("--data", type=Path, default=None)
    parser.add_argument("--sample", type=int, default=50000)
    parser.add_argument("--contamination", type=float, default=0.05)
    parser.add_argument("--scenario", choices=["fast", "explainable", "critical"], default="critical")
    parser.add_argument("--kg-limit", type=int, default=500, help="Nombre max de flux suspects dans le graphe RDF.")
    args = parser.parse_args()

    here = Path(__file__).resolve().parent
    data_arg = ["--data", str(args.data)] if args.data else []

    run([sys.executable, str(here / "inspect_dataset.py"), *data_arg])
    run([sys.executable, str(here / "anomaly_detection.py"), *data_arg, "--sample", str(args.sample), "--contamination", str(args.contamination)])
    run([sys.executable, str(here / "symbolic_diagnosis.py")])
    run([sys.executable, str(here / "build_knowledge_graph.py"), "--input", str(ROOT / "results" / "diagnosed_anomalies.csv"), "--limit", str(args.kg_limit)])
    run([sys.executable, str(here / "run_sparql_queries.py")])
    run([sys.executable, str(here / "orchestrator.py"), *data_arg, "--scenario", args.scenario])
    print("\nPipeline terminé. Regarde le dossier results/.")


if __name__ == "__main__":
    main()
