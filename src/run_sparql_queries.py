from __future__ import annotations
from pathlib import Path
from rdflib import Graph
from preprocessing import RESULTS_DIR

QUERIES = {
    "top_suspicious_flows": """
PREFIX ex: <https://example.org/hybrid-ai-network-diagnosis#>
SELECT ?flow ?score ?rank
WHERE {
  ?flow a ex:SuspiciousFlow ;
        ex:hasScore ?score ;
        ex:hasRank ?rank .
}
ORDER BY ASC(?rank)
LIMIT 10
""",
    "critical_flows": """
PREFIX ex: <https://example.org/hybrid-ai-network-diagnosis#>
SELECT ?flow ?score
WHERE {
  ?flow a ex:CriticalSuspiciousFlow ;
        ex:hasScore ?score .
}
ORDER BY DESC(?score)
LIMIT 10
""",
    "top_suspicious_sources": """
PREFIX ex: <https://example.org/hybrid-ai-network-diagnosis#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?sourceLabel (COUNT(?flow) AS ?nbFlows)
WHERE {
  ?flow a ex:SuspiciousFlow ; ex:hasSource ?source .
  ?source rdfs:label ?sourceLabel .
}
GROUP BY ?sourceLabel
ORDER BY DESC(?nbFlows)
LIMIT 10
""",
    "top_suspicious_destinations": """
PREFIX ex: <https://example.org/hybrid-ai-network-diagnosis#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT ?destinationLabel (COUNT(?flow) AS ?nbFlows)
WHERE {
  ?flow a ex:SuspiciousFlow ; ex:hasDestination ?destination .
  ?destination rdfs:label ?destinationLabel .
}
GROUP BY ?destinationLabel
ORDER BY DESC(?nbFlows)
LIMIT 10
""",
    "rules_triggered": """
PREFIX ex: <https://example.org/hybrid-ai-network-diagnosis#>
SELECT ?rule (COUNT(?flow) AS ?nbFlows)
WHERE {
  ?flow a ex:SuspiciousFlow ; ex:triggeredRule ?rule .
}
GROUP BY ?rule
ORDER BY DESC(?nbFlows)
LIMIT 10
""",
}


def main() -> None:
    ttl = RESULTS_DIR / "suspicious_flows.ttl"
    out = RESULTS_DIR / "sparql_report.md"
    g = Graph()
    g.parse(ttl, format="turtle")

    lines = ["# SPARQL Analysis Report\n\n", f"Triples loaded: **{len(g)}**\n\n"]
    for name, query in QUERIES.items():
        lines.append(f"## {name}\n\n")
        rows = list(g.query(query))
        if not rows:
            lines.append("No result.\n\n")
            continue
        for row in rows:
            lines.append("- " + " | ".join(str(x) for x in row) + "\n")
        lines.append("\n")

    out.write_text("".join(lines), encoding="utf-8")
    print(f"SPARQL report written to {out}")


if __name__ == "__main__":
    main()
