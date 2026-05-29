# DeepOrchestrator - Doctoral Proof of Concept

## Main idea

```text
Network CSV -> dataset inspection -> preprocessing -> supervised and unsupervised branches
-> anomaly scores / predicted labels -> symbolic rules -> RDF graph -> SPARQL queries
-> orchestration -> readable reports
```

DeepOrchestrator is presented as a **hybrid AI** proof of concept because it combines statistical machine learning, symbolic rules, semantic representation, and an orchestration layer.

## Official dataset sources

- **Unsupervised part**: Kaggle - *Network Traffic Dataset* by **Ravikumar Gattu**. Reference URL: `https://www.kaggle.com/datasets/ravikumargattu/network-traffic-dataset/code`. This source contains the two files used in the project: `output1.csv` and `Midterm_53_group.csv`.
- **Supervised part**: **CIC-IDS2017** (*Intrusion Detection Evaluation Dataset*) from the Canadian Institute for Cybersecurity. This dataset provides labelled network flows (`BENIGN` / attacks) used here for supervised classification.

## What is done on each dataset

### Kaggle Network Traffic Dataset - unsupervised branch

The Kaggle files are used for:

- unsupervised anomaly detection;
- Isolation Forest and Local Outlier Factor scoring;
- score fusion;
- symbolic diagnosis rules;
- RDF graph construction;
- SPARQL queries on suspicious or priority flows.

Important note: this dataset does not provide a reliable `BENIGN` / `ATTACK` label. The outputs are therefore statistical alerts and investigation signals, not confirmed attacks.

### CIC-IDS2017 - supervised branch

CIC-IDS2017 is used for:

- supervised binary classification (`BENIGN` vs `ATTACK`);
- Random Forest and Extra Trees training;
- stratified train/test split;
- cross-validation;
- hyperparameter search;
- classification metrics such as accuracy, balanced accuracy, precision, recall, F1-score, ROC-AUC, average precision, MCC and confusion matrices.

## Cross-evaluations

The project also includes two cross-evaluation experiments:

1. applying the supervised model trained on CIC-IDS2017 to the unlabelled Kaggle data in order to produce pseudo-labels and relative risk scores;
2. applying unsupervised models to CIC-IDS2017, then comparing anomaly scores with the true labels.

These experiments are exploratory. They are useful to discuss transfer, distribution shift and methodological limits, but they should not be interpreted as definitive operational validation.

## Research perspectives

A new perspective added to the report is the exploration of **reinforcement learning** using labelled data. The idea is to use CIC-IDS2017 not only to train classifiers, but also to design simulated rewards for decision policies: alert, monitor, prioritize, adjust a threshold or recommend a simulated mitigation action.

This would move DeepOrchestrator from a diagnostic pipeline toward an adaptive decision-support system.

## Key unsupervised results to highlight

| Indicator | Value |
|---|---:|
| Rows in the full Kaggle `output1.csv` dataset | 394,136 |
| Rows used in the reproducible experiment | 50,000 |
| Requested anomaly rate | 0.05 |
| Detected anomalies | 2,501 |
| Maximum observed anomaly score | 0.993 |
| Average score of the top 500 flows | 0.595 |

Most suspicious sources: `192.167.7.162` and `10.27.3.2`.
Most recurrent destinations: `146.75.78.73`, `192.167.7.162`, `10.27.3.2`.

## Recommended reading order

1. Open `docs/guide_pipeline_doctoral.pdf`.
2. Read the sections on dataset separation and main results.
3. Read the supervised and unsupervised evaluation sections.
4. Read the perspectives section for reinforcement learning and future research directions.
5. Inspect the code in `src/` if needed.

## Main commands

```bash
pip install -r requirements.txt
python src/run_pipeline.py --data data/unsupervised_output1/extracted/output1.csv --sample 50000 --scenario critical
```

## Repository structure

```text
data/                         datasets separated by source and experimental role
src/                          Python source code
queries/                      SPARQL queries
ontology/                     RDF/Turtle ontology
results_real_dataset/         computed results for the unsupervised branch
results_supervised_cicids2017/ supervised metrics and model comparison on CIC-IDS2017
results_transfer_inference/   supervised inference on unlabelled Kaggle data
results_unsupervised_on_cicids2017/ unsupervised models evaluated on CIC-IDS2017 labels
docs/                         PDF report, LaTeX source and one-page pitch
```

## Important positioning

DeepOrchestrator is a **proof of concept**, not an industrial IDS ready for deployment. Its goal is to support a doctoral discussion on hybrid AI for intrusion detection, explainability, semantic reasoning and model orchestration.

## Semantic graph visualization

The final version includes two semantic graph figures in `docs/figures/`:

- `ontology_overview_graph.png`: ontology-level view of the main classes and RDF properties.
- `rdf_instance_graph_sample.png`: example RDF instance for one suspicious flow.

They can be regenerated with:

```bash
python src/visualize_semantic_graph.py
```
