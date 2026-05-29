# Inférence supervisée sur les données non labélisées

## Principe

Le modèle supervisé est entraîné sur CIC-IDS2017, puis appliqué aux deux fichiers non labélisés du dataset Kaggle Network Traffic Dataset de Ravikumar Gattu. Comme les variables ne sont pas identiques, l'inférence utilise uniquement un sous-ensemble de variables transférables liées à la taille des paquets. Les sorties sont des pseudo-labels, pas des labels de vérité terrain.

## Variables alignées

- CIC-IDS2017 : Packet Length Mean, Max Packet Length, Min Packet Length, Packet Length Std, Packet Length Variance, Average Packet Size.
- Kaggle : Length, projetée en mean/max/min/average ; std et variance fixées à 0 car chaque ligne est un paquet/événement simple.

## Évaluation sur CIC-IDS2017 avec variables transférables

Meilleur modèle de transfert : **RandomForest**.

| Modèle | F1 attaque test | Rappel attaque | Précision attaque | ROC-AUC | MCC | FP/FN |
|---|---:|---:|---:|---:|---:|---:|
| RandomForest | 0.8511 | 0.7407 | 1.0000 | 0.9809 | 0.8597 | 0/7 |
| ExtraTrees | 0.1444 | 0.9630 | 0.0781 | 0.9886 | 0.2586 | 307/1 |

## Résultats d'inférence sur Kaggle

| Dataset Kaggle | Lignes inférées | Pseudo-attaques seuil 0.5 | Taux pseudo-attaque | Probabilité moyenne | Top 1% relatif | Top 5% relatif | Top 10% relatif |
|---|---:|---:|---:|---:|---:|---:|---:|
| kaggle_output1 | 394136 | 0 | 0.0000 | 0.0002 | 3942 | 15765 | 19707 |
| kaggle_midterm_53_group | 394136 | 0 | 0.0000 | 0.0002 | 3942 | 15765 | 19707 |

## Cohérence indirecte avec la branche non supervisée

Sur `output1.csv`, la comparaison est faite sur les 50 000 lignes déjà scorées par Isolation Forest + LOF.

- Corrélation de Spearman entre probabilité supervisée et score d'anomalie : **0.1293**.
- Part des flux du top 10% non supervisé également dans le top 10% supervisé : **1.0000**.
- Taux de pseudo-attaque dans le top 10% non supervisé : **0.0000**.
- Taux de pseudo-attaque global sur les lignes comparées : **0.0000**.

## Interprétation

L'inférence croisée montre une limite importante : au seuil absolu 0.5, aucun flux Kaggle n'est classé comme attaque. Cela indique que le transfert direct CIC-IDS2017 -> Kaggle est trop faible avec les seules variables communes disponibles. La sortie la plus utile n'est donc pas un label certain, mais un classement relatif de risque supervisé, combiné au score d'anomalie non supervisé. Un flux Kaggle est priorisé seulement lorsqu'il possède simultanément un score d'anomalie élevé et un rang supervisé élevé. Les pseudo-labels doivent rester des hypothèses de diagnostic, jamais une vérité terrain.
