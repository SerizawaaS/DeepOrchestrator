# Dataset organization and roles

This project uses two public dataset sources, but they do not play the same experimental role. They must therefore not be mixed in the report, in the code or in the interpretation of the results.

## 1. Unsupervised dataset: Kaggle Network Traffic Dataset

Source: **Kaggle - Network Traffic Dataset**, author **Ravikumar Gattu**.

Reference URL:

```text
https://www.kaggle.com/datasets/ravikumargattu/network-traffic-dataset/code
```

In this project, this source is used for the **unsupervised branch**. It is used to detect atypical behaviours without a `BENIGN` / `ATTACK` ground truth. The results are therefore **statistical alerts** and investigation signals, not classification metrics.

The unsupervised archive contains two distinct CSV files:

```text
output1.csv
Midterm_53_group.csv
```

### 1.1 Main unsupervised dataset: output1.csv

Main path:

```text
data/unsupervised_output1/extracted/output1.csv
```

Compatibility copy still available:

```text
data/output1.csv
```

Role in the project:

- main unsupervised analysis;
- scoring with Isolation Forest and Local Outlier Factor;
- score fusion;
- symbolic rule generation;
- RDF graph construction;
- SPARQL queries on priority flows.

Columns used:

```text
Timestamp, Source IP, Destination IP, Protocol, Length
```

### 1.2 Second unsupervised dataset: Midterm_53_group.csv

Main path:

```text
data/unsupervised_midterm_53_group/extracted/Midterm_53_group.csv
```

Compatibility copy still available:

```text
data/Midterm_53_group.csv
```

Role in the project:

- second dataset from the same Kaggle source;
- complementary unsupervised dataset;
- useful for testing pipeline robustness on a structure closer to a Wireshark export;
- can feed a separate RDF/SPARQL subgraph.

Main columns:

```text
Time, Source, No., Destination, Protocol, Length, Info
```

### 1.3 SPARQL subsets

To prevent RDF construction and SPARQL queries from becoming too slow, two subsets are provided:

```text
data/sparql_subsets/output1_sparql_subset_1000.csv
data/sparql_subsets/Midterm_53_group_sparql_subset_1000.csv
```

They do not replace the complete datasets. They are only used for RDF/SPARQL demonstrations and fast explanatory queries.

## 2. Supervised dataset: CIC-IDS2017

Source: **CIC-IDS2017 - Intrusion Detection Evaluation Dataset**, Canadian Institute for Cybersecurity.

Reference URL:

```text
https://www.unb.ca/cic/datasets/ids-2017.html
```

In this project, CIC-IDS2017 is used for the **supervised branch**. It contains a label column that is used to build a binary target:

```text
BENIGN = 0
ATTACK = 1
```

Raw archive location:

```text
data/supervised_cicids2017/raw_archive/archive_supervised_cicids2017.zip
```

Role in the project:

- supervised learning;
- Random Forest / Extra Trees comparison;
- stratified 75/25 train/test split;
- 3-fold cross-validation;
- hyperparameter search;
- metrics: accuracy, balanced accuracy, precision, recall, F1-score, ROC-AUC, average precision, MCC and confusion matrix.

## 3. Experimental distinction to preserve

| Source | Files | Project branch | Labels | Possible metrics |
|---|---|---|---|---|
| Kaggle Network Traffic Dataset - Ravikumar Gattu | `output1.csv`, `Midterm_53_group.csv` | Unsupervised + RDF/SPARQL | No | Anomaly scores, top flows, rules, source/destination aggregations |
| CIC-IDS2017 | Labelled CSV files in the supervised archive | Supervised learning | Yes | Accuracy, precision, recall, F1-score, ROC-AUC, MCC, cross-validation |

## 4. Automatic inventory

An inventory CSV is provided here:

```text
data/unsupervised_datasets_inventory.csv
```

It lists the two unsupervised files, their paths, row counts and columns.

## 5. Research perspective

The report now includes a perspective on reinforcement learning. In this future direction, labelled CIC-IDS2017 data could be used to define simulated rewards and learn decision policies for alerting, monitoring, threshold adjustment or analyst prioritization.
