"""Generate semantic graph visualizations for DeepOrchestrator.

The script creates two static PNG figures used by the LaTeX report:
1. ontology_overview_graph.png: conceptual classes and RDF properties.
2. rdf_instance_graph_sample.png: one concrete RDF-like flow instance.

It is intentionally lightweight and does not require a triplestore. The goal is
pedagogical: make the ontology/RDF layer understandable in the final report.
"""
from pathlib import Path
import networkx as nx
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
FIG_DIR = ROOT / "docs" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def draw_graph(graph: nx.DiGraph, pos: dict, path: Path, title: str, figsize=(13, 8)) -> None:
    plt.figure(figsize=figsize)
    node_sizes = []
    for node in graph.nodes:
        node_sizes.append(2600 if node in {"NetworkFlow", "Flow_001"} else 2100)
    nx.draw_networkx_nodes(graph, pos, node_size=node_sizes, linewidths=1.2, edgecolors="black")
    nx.draw_networkx_edges(graph, pos, arrows=True, arrowsize=18, width=1.3, connectionstyle="arc3,rad=0.04")
    nx.draw_networkx_labels(graph, pos, font_size=9, font_weight="bold")
    edge_labels = nx.get_edge_attributes(graph, "label")
    nx.draw_networkx_edge_labels(graph, pos, edge_labels=edge_labels, font_size=8, label_pos=0.52)
    plt.title(title, fontsize=15, fontweight="bold")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(path, dpi=220, bbox_inches="tight")
    plt.close()


def ontology_overview() -> None:
    g = nx.DiGraph()
    edges = [
        ("NetworkFlow", "SourceEndpoint", "hasSource"),
        ("NetworkFlow", "DestinationEndpoint", "hasDestination"),
        ("NetworkFlow", "Protocol", "hasProtocol"),
        ("NetworkFlow", "LengthMetric", "hasLength"),
        ("NetworkFlow", "AnomalyScore", "hasScore"),
        ("NetworkFlow", "RiskLevel", "hasRiskLevel"),
        ("NetworkFlow", "Rule", "triggeredRule"),
        ("NetworkFlow", "Diagnosis", "hasDiagnosis"),
        ("SuspiciousFlow", "NetworkFlow", "subClassOf"),
        ("CriticalSuspiciousFlow", "SuspiciousFlow", "subClassOf"),
        ("Orchestrator", "Rule", "uses"),
        ("Orchestrator", "RiskLevel", "assigns"),
        ("SPARQLQuery", "NetworkFlow", "queries"),
    ]
    for s, t, label in edges:
        g.add_edge(s, t, label=label)
    pos = {
        "NetworkFlow": (0, 0),
        "SuspiciousFlow": (-2.7, 1.5),
        "CriticalSuspiciousFlow": (-4.6, 2.8),
        "SourceEndpoint": (-3.2, -0.8),
        "DestinationEndpoint": (-3.2, -2.0),
        "Protocol": (-0.8, -2.2),
        "LengthMetric": (1.2, -2.2),
        "AnomalyScore": (3.2, -1.5),
        "RiskLevel": (3.6, 0.1),
        "Rule": (3.0, 1.6),
        "Diagnosis": (1.0, 2.2),
        "Orchestrator": (5.4, 1.2),
        "SPARQLQuery": (0.0, 3.4),
    }
    draw_graph(g, pos, FIG_DIR / "ontology_overview_graph.png", "DeepOrchestrator - ontology overview")


def rdf_instance_sample() -> None:
    g = nx.DiGraph()
    edges = [
        ("Flow_001", "SuspiciousFlow", "rdf:type"),
        ("Flow_001", "src_192.168.1.10", "hasSource"),
        ("Flow_001", "dst_10.0.0.5", "hasDestination"),
        ("Flow_001", "TCP", "hasProtocol"),
        ("Flow_001", "Length=34500", "hasLength"),
        ("Flow_001", "Score=0.87", "hasScore"),
        ("Flow_001", "High", "hasRiskLevel"),
        ("Flow_001", "R3: high score", "triggeredRule"),
        ("Flow_001", "R7: repeated source", "triggeredRule"),
        ("Flow_001", "Potential scanning source", "hasDiagnosis"),
        ("Score=0.87", "High", "threshold mapping"),
    ]
    for s, t, label in edges:
        g.add_edge(s, t, label=label)
    pos = {
        "Flow_001": (0, 0),
        "SuspiciousFlow": (0, 2.4),
        "src_192.168.1.10": (-3.5, 1.0),
        "dst_10.0.0.5": (-3.5, -0.8),
        "TCP": (-1.4, -2.2),
        "Length=34500": (1.2, -2.2),
        "Score=0.87": (3.0, -0.9),
        "High": (4.6, 0.6),
        "R3: high score": (2.3, 1.8),
        "R7: repeated source": (4.4, 2.2),
        "Potential scanning source": (0.0, -3.3),
    }
    draw_graph(g, pos, FIG_DIR / "rdf_instance_graph_sample.png", "DeepOrchestrator - RDF sample instance")


if __name__ == "__main__":
    ontology_overview()
    rdf_instance_sample()
    print(f"Figures written to {FIG_DIR}")
