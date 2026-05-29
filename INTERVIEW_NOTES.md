# Interview Notes

## 2-minute pitch

I built a hybrid AI prototype for network anomaly diagnosis. The system first detects suspicious flows using ML-based anomaly detection, mainly Isolation Forest and Local Outlier Factor. It then applies symbolic rules to transform anomaly scores into diagnostic hypotheses. The suspicious flows are represented in an RDF knowledge graph, which allows SPARQL queries over sources, destinations, anomaly scores and triggered rules. Finally, an orchestration layer selects and combines methods depending on the operational context: latency, explainability, uncertainty and criticality.

## Key sentence

The main idea is not only anomaly detection, but cooperation between heterogeneous approaches: statistical detection, semantic representation, symbolic reasoning and context-aware orchestration.

## What I would improve next

I would add a richer OWL ontology, topology-aware reasoning, SHAP explanations and a more formal orchestration policy evaluated under latency and accuracy constraints.
