# Detection policy

## Scores

The detector is a LightGBM binary classifier over the flow features in `sentinelai.schema`. Its
raw output is recalibrated with isotonic regression fitted on the validation partition. The
calibrated score estimates the share of attack flows among validation flows with a similar raw
score. It is not the probability that an incident occurred, and it is only as reliable as the
similarity between scored traffic and the training data.

## Thresholds and verdicts

Two thresholds are chosen on the validation partition after calibration:

| Threshold | Rule | Default target |
| --- | --- | --- |
| Alert | Lowest calibrated score whose validation false-positive rate does not exceed the target | 0.1% |
| Uncertain | Same rule with a looser target, capped at the alert threshold | 1% |

| Verdict | Condition | Stored as |
| --- | --- | --- |
| `model_alert` | score ≥ alert threshold | detection event |
| `uncertain` | uncertain threshold ≤ score < alert threshold | detection event, severity `low` |
| `benign` | score < uncertain threshold | flow row only |

The test partition plays no part in choosing either threshold.

## Severity

Severity applies to `model_alert` events and depends on the attack category predicted by a
separate LightGBM classifier trained on attack flows only:

| Predicted category | Severity | Reason |
| --- | --- | --- |
| infiltration | critical | Indicates a host inside the network already under attacker control |
| bot | high | Indicates a compromised host in contact with a controller |
| web_attack | high | Injection or credential attacks against an application |
| dos, ddos | high | Loss of service availability |
| brute_force | medium | Credential guessing; flow statistics cannot show whether it succeeded |
| other or unknown | medium | No category-specific evidence |

This policy is provisional. It encodes impact assumptions, not measurements, and has not been
validated with analysts.

## Review states

Events start as `new`. Analysts move them through `investigating`, `unresolved`, `benign` and
`confirmed`; allowed transitions are defined in `sentinelai.store.TRANSITIONS`. No automated path
sets `confirmed` or `benign`. Every transition is recorded with a note in the `reviews` table.

## Explanations

Each event stores the eight largest TreeSHAP contributions from LightGBM (`pred_contrib`). With
all features included, contributions plus the bias term equal the detector's raw log-odds; a test
checks this identity. Contributions describe the model's computation, not the cause of an attack.
Benign reference values (median and 95th percentile) come from benign flows in the training
partition.
