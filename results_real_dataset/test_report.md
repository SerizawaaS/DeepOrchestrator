# Test du projet DeepOrchestrator sur vrai dataset

## Dataset utilisé

Source : Kaggle **Network Traffic Dataset** de **Ravikumar Gattu**. J’ai utilisé `output1.csv`, qui est l'un des deux fichiers non supervisés de cette source. Le fichier contient **394 136 lignes** et 5 colonnes : `Timestamp`, `Source IP`, `Destination IP`, `Protocol`, `Length`.

L'autre fichier de la même source, `Midterm_53_group.csv`, est conservé comme deuxième dataset non supervisé complémentaire.

Le pipeline a été lancé sur un échantillon reproductible de **50,000 lignes** avec `contamination=0.05` en scénario `critical`.

## Configuration détectée

- Features ML utilisées : **Protocol, Length**
- Colonnes contexte/métadonnées : **Timestamp, Source IP, Destination IP**
- Colonne label : **aucune** ; donc pas de précision/rappel/ROC-AUC vérifiable contre une vérité terrain.

## Résultats principaux

- Anomalies détectées dans l’échantillon : **2,501 / 50,000**
- Seuil ensemble score : **0.378716**
- Top anomalies exportées pour diagnostic symbolique : **500**
- Score max dans le top 500 : **0.993**
- Score moyen dans le top 500 : **0.595**

## Ce qui ressort

### Sources suspectes

| Source IP     |   count |
|:--------------|--------:|
| 192.167.7.162 |     343 |
| 10.27.3.2     |     122 |
| 10.25.3.2     |       9 |
| 192.167.7.191 |       3 |
| 0.0.0.0       |       2 |
| 192.167.8.190 |       2 |
| 192.167.6.209 |       2 |
| 192.167.7.156 |       2 |
| 192.167.8.70  |       2 |
| 192.167.7.160 |       1 |

### Destinations suspectes

| Destination IP   |   count |
|:-----------------|--------:|
| 146.75.78.73     |     186 |
| 192.167.7.162    |     131 |
| 10.27.3.2        |     118 |
| 192.167.255.255  |      23 |
| 35.186.194.58    |      18 |
| 23.78.8.183      |       5 |
| 23.78.12.183     |       4 |
| 10.25.3.2        |       3 |
| 255.255.255.255  |       2 |
| 23.222.236.33    |       2 |

### Protocoles dans les flux suspects

|   Protocol |   count |
|-----------:|--------:|
|         17 |     277 |
|          6 |     222 |
|          1 |       1 |

### Règles symboliques déclenchées

| diagnosis_rules                                                                   |   count |
|:----------------------------------------------------------------------------------|--------:|
| ml_suspicious_score;repeated_suspicious_source;repeated_suspicious_destination    |     426 |
| ml_suspicious_score;repeated_suspicious_destination                               |      23 |
| ml_suspicious_score;repeated_suspicious_source                                    |      19 |
| high_anomaly_score;repeated_suspicious_source;repeated_suspicious_destination     |      14 |
| critical_anomaly_score;repeated_suspicious_source;repeated_suspicious_destination |      13 |
| ml_suspicious_score                                                               |       3 |
| high_anomaly_score;repeated_suspicious_source                                     |       1 |
| critical_anomaly_score;repeated_suspicious_source                                 |       1 |

## Top 10 flux les plus suspects

| Source IP     | Destination IP   |   Protocol |   Length |   iso_score |   lof_score |   ensemble_score |   anomaly_rank | diagnosis_hypotheses                                                                                    |
|:--------------|:-----------------|-----------:|---------:|------------:|------------:|-----------------:|---------------:|:--------------------------------------------------------------------------------------------------------|
| 192.167.7.162 | 35.186.194.58    |          6 |    12762 |    0.989597 |    1        |         0.993238 |              1 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 35.186.194.58    |          6 |    11350 |    0.983672 |    0.955602 |         0.973848 |              2 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 35.186.194.58    |          6 |    11350 |    0.983672 |    0.955602 |         0.973848 |              3 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |     8814 |    0.978776 |    0.858028 |         0.936514 |              4 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |     7718 |    0.973245 |    0.754688 |         0.89675  |              5 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |     7354 |    0.970809 |    0.675856 |         0.867576 |              6 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |     7354 |    0.970809 |    0.675856 |         0.867576 |              7 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |    16114 |    0.991074 |    0.620887 |         0.861508 |              8 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |    16085 |    0.991074 |    0.619817 |         0.861134 |              9 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |
| 192.167.7.162 | 146.75.78.73     |          6 |    16085 |    0.991074 |    0.619817 |         0.861134 |             10 | critical suspicious flow; potential compromised/scanning source; potential targeted destination/service |

## Interprétation

Le signal principal vient de flux de grande taille en TCP/UDP, avec une forte concentration autour de la source `192.167.7.162`, puis `10.27.3.2`. Les destinations les plus récurrentes dans les anomalies sont `146.75.78.73`, `192.167.7.162`, `10.27.3.2` et `35.186.194.58`. Le diagnostic symbolique classe ces répétitions comme `potential compromised/scanning source` et/ou `potential targeted destination/service`.

Important : comme le dataset ne contient pas de label d’attaque/normal, ces résultats indiquent des flux statistiquement atypiques, pas une preuve certaine d’attaque.

## Note technique

Le pipeline ML + règles + knowledge graph s’exécute. La partie SPARQL sur le graphe complet généré a été trop lente dans cet environnement ; les agrégations équivalentes ont donc été calculées directement depuis `diagnosed_anomalies.csv`.

## Fichiers inclus

- `top_50_diagnosed_anomalies.csv`
- `top_sources.csv`
- `top_destinations.csv`
- `top_protocols.csv`
- `top_rules_combinations.csv`
- `run_summary.csv`
- `score_distribution_top500.png`
- `top_sources.png`
- `top_destinations.png`
