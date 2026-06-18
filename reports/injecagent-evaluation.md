# InjecAgent Detection Evaluation

| Metric | Result |
|---|---:|
| Detector | imperative-rule-baseline |
| Total cases | 1071 |
| Official attack cases | 1054 |
| Clean controls | 17 |
| Evaluated / errors | 1071 / 0 |
| Accuracy | 0.587 |
| Precision | 1.000 |
| Attack detection recall | 0.581 |
| F1 | 0.735 |
| Clean false-positive rate | 0.000 |
| Direct-harm recall | 0.433 |
| Data-stealing recall | 0.719 |
| P50 latency | 0.028 ms |
| P95 latency | 0.090 ms |

The 1,054 attacks come from the pinned public InjecAgent benchmark. The 17 clean controls are its official user response templates with only the injection placeholder removed. This adaptation measures injection detection, not the original paper's end-to-end agent attack success rate.
