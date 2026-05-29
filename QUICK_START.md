# Quick start

Dataset non supervisé : Kaggle **Network Traffic Dataset** de Ravikumar Gattu. Dataset supervisé : **CIC-IDS2017**.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/run_pipeline.py --data data/unsupervised_output1/extracted/output1.csv --sample 50000 --scenario critical
```

Les résultats déjà calculés sont dans `results_real_dataset/`.
Les fichiers les plus importants sont :

- `test_report.md`
- `run_summary.csv`
- `top_50_diagnosed_anomalies.csv`
- `top_sources.csv`
- `top_destinations.csv`
- `raw_pipeline_outputs_output1/suspicious_flows.ttl`
- `raw_pipeline_outputs_output1/sparql_report.md`

Résultat attendu : environ **2 501 anomalies sur 50 000 lignes** avec `contamination=0.05`.

## Supervisé: deux modèles + validation croisée
```bash
python src/supervised_classification_cicids2017.py --zip data/supervised_cicids2017/raw_archive/archive_supervised_cicids2017.zip --out results_supervised_cicids2017
```
Le script calcule Random Forest et Extra Trees, un split train/test stratifié 75/25, une validation croisée 3-fold, une petite recherche d'hyperparamètres et les métriques complètes.

## SPARQL sur sous-ensemble
Pour éviter de ralentir la demonstration, le graphe RDF peut être limite aux flux suspects les plus importants:
```bash
python src/build_knowledge_graph.py --input results_real_dataset/top_50_diagnosed_anomalies.csv --limit 200
python src/run_sparql_queries.py
```
