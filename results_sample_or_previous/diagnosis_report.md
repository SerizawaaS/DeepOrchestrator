# Symbolic Diagnosis Report

This report demonstrates a rule-based diagnostic layer on top of ML anomaly scores.

Total suspicious flows analyzed: **200**

Mean ensemble score: **0.631**

Max ensemble score: **0.827**

## Triggered rules

- `ml_suspicious_score`: 187 flows
- `repeated_suspicious_destination`: 181 flows
- `repeated_suspicious_source`: 165 flows
- `high_anomaly_score`: 13 flows
- `unusual_or_sensitive_protocol`: 6 flows

## Top suspicious sources

- `192.167.7.162`: 94 suspicious flows
- `192.167.7.164`: 30 suspicious flows
- `10.27.3.2`: 22 suspicious flows
- `184.25.172.182`: 10 suspicious flows
- `192.167.7.157`: 6 suspicious flows
- `146.75.78.27`: 3 suspicious flows
- `VMware_8a:ee:57`: 2 suspicious flows
- `VMware_8a:7b:40`: 2 suspicious flows
- `VMware_8a:5a:27`: 2 suspicious flows
- `10.25.3.2`: 2 suspicious flows

## Top suspicious destinations

- `192.167.7.162`: 83 suspicious flows
- `192.167.7.164`: 35 suspicious flows
- `10.27.3.2`: 29 suspicious flows
- `Broadcast`: 14 suspicious flows
- `146.75.78.73`: 8 suspicious flows
- `255.255.255.255`: 6 suspicious flows
- `184.25.172.182`: 6 suspicious flows
- `35.186.194.58`: 2 suspicious flows
- `23.21.4.30`: 2 suspicious flows
- `VMware_8a:72:75`: 2 suspicious flows

## Interpretation

The symbolic layer converts raw anomaly scores into diagnostic hypotheses. In a PhD-oriented extension, thèse rules can be migrated to OWL/SWRL, connected to topology knowledge, and orchestrated with additional detectors.
