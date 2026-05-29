# Symbolic Diagnosis Report

This report demonstrates a rule-based diagnostic layer on top of ML anomaly scores.

Total suspicious flows analyzed: **500**

Mean ensemble score: **0.595**

Max ensemble score: **0.993**

## Triggered rules

- `repeated_suspicious_destination`: 476 flows
- `repeated_suspicious_source`: 474 flows
- `ml_suspicious_score`: 471 flows
- `high_anomaly_score`: 15 flows
- `critical_anomaly_score`: 14 flows

## Top suspicious sources

- `192.167.7.162`: 343 suspicious flows
- `10.27.3.2`: 122 suspicious flows
- `10.25.3.2`: 9 suspicious flows
- `192.167.7.191`: 3 suspicious flows
- `0.0.0.0`: 2 suspicious flows
- `192.167.8.190`: 2 suspicious flows
- `192.167.6.209`: 2 suspicious flows
- `192.167.7.156`: 2 suspicious flows
- `192.167.8.70`: 2 suspicious flows
- `192.167.7.160`: 1 suspicious flows

## Top suspicious destinations

- `146.75.78.73`: 186 suspicious flows
- `192.167.7.162`: 131 suspicious flows
- `10.27.3.2`: 118 suspicious flows
- `192.167.255.255`: 23 suspicious flows
- `35.186.194.58`: 18 suspicious flows
- `23.78.8.183`: 5 suspicious flows
- `23.78.12.183`: 4 suspicious flows
- `10.25.3.2`: 3 suspicious flows
- `255.255.255.255`: 2 suspicious flows
- `23.222.236.33`: 2 suspicious flows

## Interpretation

The symbolic layer converts raw anomaly scores into diagnostic hypotheses. In a PhD-oriented extension, thèse rules can be migrated to OWL/SWRL, connected to topology knowledge, and orchestrated with additional detectors.
