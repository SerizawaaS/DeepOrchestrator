# Semantic Graph Visualization

This folder adds two static visualizations of the DeepOrchestrator semantic layer.

## Generated figures

- `docs/figures/ontology_overview_graph.png` shows the conceptual ontology: `NetworkFlow`, endpoints, protocol, length, anomaly score, risk level, triggered rules, diagnosis, SPARQL queries, and the orchestrator.
- `docs/figures/rdf_instance_graph_sample.png` shows an RDF-like example for one suspicious flow. It illustrates how a machine learning output becomes a set of explainable RDF relations.

## Why this visualization was added

The ontology is easier to understand when it is shown as a graph. The first figure explains the schema level, while the second figure explains the instance level. Together, they show how DeepOrchestrator connects machine learning outputs, symbolic rules, semantic representation, and SPARQL queries.

## Regeneration

Run:

```bash
python src/visualize_semantic_graph.py
```

The script writes the figures into:

```text
docs/figures/
```
