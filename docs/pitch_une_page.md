# Résumé d'une page pour presentation doctorale

## Titre
DeepOrchestrator : détection et diagnostic d'anomalies réseau par IA hybride.

## Probleme
Un modèle de machine learning peut signaler des anomalies, mais il explique rarement pourquoi elles sont importantes. Des règles explicites sont comprehensibles, mais moins adaptatives. J'ai donc combine les deux.

## Approche
J'ai structuré un pipeline complet : lecture CSV, preprocessing, détection non supervisée, diagnostic symbolique, graphe RDF, requêtes SPARQL et orchestration.

## Algorithmes
- Isolation Forest pour les anomalies globales.
- Local Outlier Factor pour les anomalies locales.
- Fusion ponderee des scores.
- Règles symboliques pour l'explicabilité.
- RDF/SPARQL pour representer et interroger les anomalies.

## Résultats
- Dataset complet : 394 136 lignes.
- Test reproductible : 50 000 lignes.
- Anomalies détectées : 2 501.
- Source la plus suspecte : 192.167.7.162 avec 343 flux suspects.
- Destination la plus suspecte : 146.75.78.73 avec 186 flux suspects.
- Score maximal : 0.993.

## Limite
Sans label attaque/normal, je ne peux pas annoncer une accuracy. Je presente les résultats comme des signaux d'investigation.

## Contribution
La valeur du projet est l'architecture hybride : ML, règles, graphe de connaissances, SPARQL et orchestration dans une chaîne reproductible.


Datasets : la partie non supervisée utilise Kaggle Network Traffic Dataset de Ravikumar Gattu (`output1.csv`, `Midterm_53_group.csv`), tandis que la partie supervisée utilise CIC-IDS2017.
