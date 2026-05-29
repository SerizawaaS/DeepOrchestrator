# Partie supervisée CIC-IDS2017

Source : **CIC-IDS2017**, dataset labellisé du Canadian Institute for Cybersecurity. Cette partie est séparée de la branche non supervisée Kaggle Network Traffic Dataset.
- Lignes totales profilees: 2,830,743
- BENIGN: 2,273,097; attaques: 557,646 (19.7%)
- Échantillon supervisé utilisé pour entraînement/CV: 8,860 lignes; train=6,645; test=2,215; variables=66
- Split: train/test stratifié 75/25, random_state=42. Le test reste isolé jusqu à l évaluation finale.
- Validation croisée: StratifiedKFold 3 folds sur le train uniquement; sélection par F1 attaque.
- Recherche d'hyperparamètres: grille manuelle sur n_estimators, max_depth et min_samples_leaf pour les deux modèles.

## Résultats test
| model        |   accuracy |   balanced_accuracy |   précision_attack |   recall_attack |   f1_attack |   roc_auc |   average_précision |      mcc | best_params                                                    |
|:-------------|-----------:|--------------------:|-------------------:|----------------:|------------:|----------:|--------------------:|---------:|:---------------------------------------------------------------|
| RandomForest |   0.998646 |            0.998268 |           0.998599 |        0.997203 |    0.997901 |  0.999841 |            0.999643 | 0.996901 | {"n_estimators": 40, "max_depth": null, "min_samples_leaf": 1} |
| ExtraTrees   |   0.99684  |            0.996935 |           0.993036 |        0.997203 |    0.995115 |  0.999839 |            0.999657 | 0.992784 | {"n_estimators": 50, "max_depth": null, "min_samples_leaf": 1} |

## Distribution des labels
| label                      |    rows | type    |
|:---------------------------|--------:|:--------|
| BENIGN                     | 2273097 | normal  |
| DoS Hulk                   |  231073 | attaque |
| PortScan                   |  158930 | attaque |
| DDoS                       |  128027 | attaque |
| DoS GoldenEye              |   10293 | attaque |
| FTP-Patator                |    7938 | attaque |
| SSH-Patator                |    5897 | attaque |
| DoS slowloris              |    5796 | attaque |
| DoS Slowhttptest           |    5499 | attaque |
| Bot                        |    1966 | attaque |
| Web Attack � Brute Force   |    1507 | attaque |
| Web Attack � XSS           |     652 | attaque |
| Infiltration               |      36 | attaque |
| Web Attack � Sql Injection |      21 | attaque |
| Heartbleed                 |      11 | attaque |
