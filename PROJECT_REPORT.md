# Project Report — DeepOrchestrator

## 1. Objective

This project explores how heterogeneous algorithmic approaches can cooperate for network anomaly diagnosis. It is designed as a fast-track demonstrator for a PhD topic involving self-orchestration, semantic reasoning and anomaly diagnosis in complex network systems.

## 2. Datasets

- **Unsupervised branch**: Kaggle *Network Traffic Dataset* by Ravikumar Gattu. The project uses `output1.csv` as the main unsupervised file and `Midterm_53_group.csv` as a complementary unsupervised file. This branch has no attack/normal ground truth, so it produces anomaly scores and symbolic/SPARQL explanations.
- **Supervised branch**: **CIC-IDS2017**. This branch contains labels and is used for Random Forest / Extra Trees classification, stratified train/test split, cross-validation, hyperparameter search and final metrics.

## 3. Method

The pipeline combines five complementary layers:

1. **Data preprocessing**: automatic feature inference from CSV files.
2. **ML anomaly detection**: Isolation Forest and Local Outlier Factor.
3. **Symbolic diagnosis**: rule-based hypotheses from anomaly scores and endpoint aggregation.
4. **Knowledge graph representation**: RDF graph describing suspicious flows, endpoints, scores, metrics and triggered rules.
5. **SPARQL analysis**: graph queries for suspicious sources, destinations, critical flows and triggered rules.
6. **Orchestration**: scenario-based selection of methods according to latency, explainability, uncertainty and criticality.

## 4. Why this matches the PhD topic

The prototype demonstrates cooperation between heterogeneous methods instead of relying on a single model. The orchestration layer makes the cooperation explicit: under a fast scenario, it selects lightweight detection and simple rules; under an explainable or critical scenario, it combines ML, semantic representation, SPARQL and symbolic diagnosis.

## 5. Current limitations

- The dataset is public and generic, not an operator-grade telecom dataset.
- The symbolic rules are simple Python rules.
- The RDF graph is a lightweight semantic representation, not yet a full OWL reasoning system.
- Temporal and topology-aware reasoning are future extensions.

## 6. Next steps

- Add OWL/SWRL rules for formal reasoning.
- Add SHAP explanations for feature-level interpretability.
- Integrate topology data to support root-cause analysis.
- Evaluate orchestration policies under multiple constraints: accuracy, latency, interpretability and robustness.

## Updated orchestration with supervised branch

The orchestration layer now explicitly considers the supervised CICIDS2017 branch. When labels are detected, the pipeline activates a supervised workflow: binary BENIGN vs ATTACK target, stratified 75/25 train/test split, cross-validation on the training set, hyperparameter search, Random Forest / Extra Trees comparison, and final metrics on the untouched test set.

The rules are made explicit:
- no labels -> unsupervised anomaly detection and symbolic/RDF explanation only;
- labels available -> supervised classification and complete metrics;
- imbalanced labels -> stratified split, class weights and robust metrics;
- critical scenario -> combine anomaly score, supervised attack probability, repeated endpoints and triggered rules;
- slow SPARQL -> build a reproducible priority subgraph instead of querying the full RDF graph.
