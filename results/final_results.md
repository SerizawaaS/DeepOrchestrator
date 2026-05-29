# Résultats finaux du projet

Ce fichier regroupe la synthèse finale des trois blocs du projet : détection non supervisée, classification supervisée, orchestration symbolique/SPARQL.

## 1. Résumé global

Le projet combine :

1. une branche **non supervisée** appliquée au dataset Kaggle **Network Traffic Dataset** de Ravikumar Gattu, sans colonne label ;
2. une branche **supervisée** appliquée au dataset **CIC-IDS2017**, avec labels `BENIGN` / attaques ;
3. une couche **orchestration** qui décide quelles branches activer selon les labels disponibles, la criticité, le besoin d'explicabilité et le coût SPARQL.

## 2. Partie non supervisée

Dataset utilisé : `output1.csv`, issu du Kaggle **Network Traffic Dataset** de Ravikumar Gattu. Le fichier `Midterm_53_group.csv` appartient à la même source et sert de deuxième jeu non supervisé complémentaire.

- Taille du dataset initial : **394 136 lignes**.
- Colonnes principales : `Timestamp`, `Source IP`, `Destination IP`, `Protocol`, `Length`.
- Colonne label : **absente**.
- Échantillon exécuté : **50 000 lignes**.
- Méthodes : Isolation Forest, Local Outlier Factor, fusion de scores.
- Taux de contamination configuré : **0.05**.
- Anomalies détectées : **2 501 / 50 000**.
- Flux exportés pour diagnostic symbolique : **top 500**.
- Score maximal dans le top 500 : **0.993**.
- Score moyen dans le top 500 : **0.595**.

### Sources les plus suspectes

| Source IP | Nombre de flux suspects |
|---|---:|
| 192.167.7.162 | 343 |
| 10.27.3.2 | 122 |
| 10.25.3.2 | 9 |

### Destinations les plus suspectes

| Destination IP | Nombre de flux suspects |
|---|---:|
| 146.75.78.73 | 186 |
| 192.167.7.162 | 131 |
| 10.27.3.2 | 118 |
| 192.167.255.255 | 23 |
| 35.186.194.58 | 18 |

### Règles symboliques principales

| Règles déclenchées | Nombre |
|---|---:|
| `ml_suspicious_score;repeated_suspicious_source;repeated_suspicious_destination` | 426 |
| `ml_suspicious_score;repeated_suspicious_destination` | 23 |
| `ml_suspicious_score;repeated_suspicious_source` | 19 |
| `high_anomaly_score;repeated_suspicious_source;repeated_suspicious_destination` | 14 |
| `critical_anomaly_score;repeated_suspicious_source;repeated_suspicious_destination` | 13 |

Interprétation : cette partie détecte des flux statistiquement atypiques, mais elle ne prouve pas une attaque car le dataset ne contient pas de vérité terrain.

## 3. Partie supervisée

Dataset utilisé : **CIC-IDS2017**, conservé dans `data/supervised_cicids2017/raw_archive/archive_supervised_cicids2017.zip`.

- Lignes totales profilées : **2 830 743**.
- BENIGN : **2 273 097**.
- Attaques : **557 646**, soit environ **19.7 %**.
- Échantillon supervisé utilisé pour l'entraînement et la validation : **8 860 lignes**.
- Variables utilisées : **66**.
- Découpage : **train/test stratifié 75/25**, avec `random_state=42`.
- Train : **6 645 lignes**.
- Test : **2 215 lignes**.
- Le test est isolé jusqu'à l'évaluation finale.
- Validation croisée : **StratifiedKFold 3 folds** sur le train uniquement.
- Critère de sélection : **F1 attaque**.
- Recherche d'hyperparamètres : grille sur `n_estimators`, `max_depth`, `min_samples_leaf`.

### Modèles supervisés

Deux modèles sont entraînés et comparés :

1. **Random Forest** ;
2. **Extra Trees**.

### Résultats sur le jeu de test

| Modèle | Accuracy | Balanced accuracy | Précision attaque | Recall attaque | F1 attaque | ROC-AUC | Average precision | MCC | Meilleurs hyperparamètres |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Random Forest | 0.998646 | 0.998268 | 0.998599 | 0.997203 | 0.997901 | 0.999841 | 0.999643 | 0.996901 | `n_estimators=40`, `max_depth=None`, `min_samples_leaf=1` |
| Extra Trees | 0.996840 | 0.996935 | 0.993036 | 0.997203 | 0.995115 | 0.999839 | 0.999657 | 0.992784 | `n_estimators=50`, `max_depth=None`, `min_samples_leaf=1` |

Conclusion supervisée : Random Forest donne le meilleur compromis global sur F1 attaque et MCC, tandis qu'Extra Trees reste très proche et obtient une average précision légèrement supérieure.

## 4. Orchestration

La couche d'orchestration relié les branches non supervisée, supervisée, symbolique et SPARQL.

### Règles principales

| Règle | Condition | Action |
|---|---|---|
| R1 | Aucune colonne label détectée | Activer la détection non supervisée et ne pas calculer de métriques supervisées. |
| R2 | Colonne label détectée | Activer la branche supervisée avec Random Forest et Extra Trees. |
| R3 | Train/test disponible | Appliquer un split stratifié 75/25 puis garder le test isolé. |
| R4 | Plusieurs modèles disponibles | Comparer les modèles par validation croisée et métriques test. |
| R5 | Scores supervisés disponibles | Combiner probabilité d'attaque et score d'anomalie. |
| R6 | Graphe RDF/SPARQL trop grand ou contrainte de latence | Limiter SPARQL à un sous-ensemble prioritaire reproductible. |
| R7 | Besoin d'explicabilité | Appliquer règles symboliques, RDF et requêtes SPARQL ou agrégations équivalentes. |
| R8 | Criticité élevée | Prioriser les flux à score élevé, probabilité d'attaque élevée, sources/destinations répétées ou règles multiples. |

### Politique SPARQL

La partie SPARQL peut devenir coûteuse si le graphe RDF contient trop de flux. Pour garder un temps d'exécution raisonnable, le projet utilise un sous-ensemble prioritaire de **500 flux**.

Critères de sélection du sous-ensemble :

1. score d'anomalie élevé ;
2. probabilité supervisée d'attaque élevée si disponible ;
3. source répétée ;
4. destination répétée ;
5. nombre élevé de règles symboliques déclenchées.

## 5. Fichiers de résultats importants

- `results/final_results.md` : synthèse finale.
- `results/orchestration_report.json` : sortie structurée de l'orchestrateur.
- `results_real_dataset/test_report.md` : rapport non supervisé sur le dataset sans labels.
- `results_real_dataset/top_50_diagnosed_anomalies.csv` : top flux suspects non supervisés.
- `results_supervised_cicids2017/supervised_report.md` : rapport supervisé.
- `results_supervised_cicids2017/supervised_metrics_all_models.csv` : métriques de Random Forest et Extra Trees.
- `results_supervised_cicids2017/cv_grid_results.csv` : résultats de validation croisée et recherche d'hyperparamètres.
- `docs/guide_pipeline_doctoral.pdf` : PDF final du projet.

## 6. Limites

- Les résultats non supervisés signalent des anomalies statistiques, pas une preuve formelle d'attaque.
- Le dataset non supervisé ne permet pas de calculer accuracy, F1 ou ROC-AUC, car il ne contient pas de labels.
- Les métriques supervisées sont calculées sur un échantillon afin de garder un temps d'exécution raisonnable.
- SPARQL est appliqué sur un sous-ensemble prioritaire pour éviter une explosion du temps de requête.

## Sources et correction datasets non supervisés

Le dataset non supervisé est le Kaggle **Network Traffic Dataset** de Ravikumar Gattu. Il contient deux fichiers distincts utilisés séparément :

- `output1.csv`, maintenant rangé dans `data/unsupervised_output1/extracted/output1.csv` ;
- `Midterm_53_group.csv`, maintenant rangé dans `data/unsupervised_midterm_53_group/extracted/Midterm_53_group.csv`.

Des sous-ensembles SPARQL de 1 000 lignes sont disponibles dans `data/sparql_subsets/` pour éviter les temps de construction RDF et de requêtage trop longs.


## Mentions finales à conserver dans le rapport

- **Non supervisé** : Kaggle *Network Traffic Dataset* — Ravikumar Gattu (`output1.csv` et `Midterm_53_group.csv`). Cette branche produit des scores d'anomalie, des règles symboliques, des top sources/destinations et des sous-graphes RDF/SPARQL. Elle ne produit pas de F1 ou ROC-AUC faute de labels.
- **Supervisé** : CIC-IDS2017 — Canadian Institute for Cybersecurity. Cette branche produit les modèles Random Forest / Extra Trees, le split train/test, la validation croisée, la recherche d'hyperparamètres et les métriques de classification.

## Évaluation inverse : modèles non supervisés sur CIC-IDS2017

Une expérience supplémentaire a été ajoutee pour tester les modèles non supervisés sur le dataset supervisé CIC-IDS2017. Les labels ne sont pas utilisés pendant l'apprentissage des modèles non supervisés ; ils servent uniquement à évaluer les scores d'anomalie après coup.

- Sous-ensemble : 7 526 lignes, dont 5 000 BENIGN et 2 526 attaques.
- Split : 75/25 stratifié.
- Variables numériques conservees : 66.
- Modèles testes : Isolation Forest, Local Outlier Factor et K-Means Distance.

| Modèle | ROC-AUC | Average precision | Balanced accuracy | F1 attaque | MCC |
|---|---:|---:|---:|---:|---:|
| Isolation Forest | 0.6156 | 0.3881 | 0.5343 | 0.3813 | 0.0685 |
| K-Means Distance | 0.5142 | 0.3335 | 0.4199 | 0.2294 | -0.1602 |
| Local Outlier Factor | 0.3633 | 0.2730 | 0.4080 | 0.2136 | -0.1840 |

Conclusion : Isolation Forest est le meilleur modèle non supervisé dans cette évaluation inverse. Les résultats confirment que la détection d'anomalies est utile pour la priorisation, mais qu'elle reste moins performante que les modèles supervisés lorsque des labels fiables sont disponibles.
