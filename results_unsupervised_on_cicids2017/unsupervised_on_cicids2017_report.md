# Évaluation des modèles non supervisés sur CIC-IDS2017

## Objectif

Cette expérience inverse la logique habituelle du projet. Les modèles non supervisés, utilisés au départ sur le dataset Kaggle non labellisé, sont appliqués ici au dataset supervisé CIC-IDS2017. Les labels CIC-IDS2017 ne sont pas utilisés pendant l'apprentissage des modèles non supervisés. Ils servent uniquement à évaluer, après coup, si les scores d'anomalie separent correctement les flux BENIGN et les attaques.

## Protocole

- Dataset : CIC-IDS2017.
- Sous-ensemble utilise : 7526 lignes, dont 2526 attaques et 5000 BENIGN.
- Split : 75/25 stratifié.
- Train : 5644 lignes ; test : 1882 lignes.
- Variables numériques conservees : 66.
- Modèles testes : Isolation Forest, Local Outlier Factor en mode novelty, K-Means avec distance au centroïde.
- Seuillage : les observations avec les plus hauts scores d'anomalie sont marquees comme attaques selon le taux d'attaque observe dans le train (0.3356).

## Résultats

| Modèle non supervisé | ROC-AUC | Average précision | Balanced accuracy | Precision attaque | Rappel attaque | F1 attaque | MCC | FP/FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| IsolationForest | 0.6156 | 0.3881 | 0.5343 | 0.3813 | 0.3813 | 0.3813 | 0.0685 | 391/391 |
| KMeansDistance | 0.5142 | 0.3335 | 0.4199 | 0.2294 | 0.2294 | 0.2294 | -0.1602 | 487/487 |
| LocalOutlierFactor | 0.3633 | 0.2730 | 0.4080 | 0.2136 | 0.2136 | 0.2136 | -0.1840 | 497/497 |

## Clustering K-Means

La pureté globale des clusters K-Means par rapport au label binaire BENIGN/ATTACK est de **0.7455**. Cette mesure indique si les clusters regroupent naturellement des flux de même type, même si K-Means n'a pas accès aux labels pendant l'apprentissage.

## Interpretation

Le meilleur modèle selon ROC-AUC est **IsolationForest** avec ROC-AUC = **0.6156** et Average Precision = **0.3881**. Cela montre que les modèles non supervisés peuvent être évalués sur CIC-IDS2017 en utilisant les labels comme vérité terrain après coup. En revanche, les performances restent inférieures à celles des modèles supervisés, car les modèles non supervisés ne cherchent pas a apprendre explicitement la frontiere BENIGN/attaque. Leur rôle est plutôt de produire un score d'anomalie utile pour la priorisation et l'orchestration.
