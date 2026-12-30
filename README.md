# SentinelAI

SentinelAI is a flow-level network intrusion detection research system. It trains calibrated
classifiers on network flow records, turns their output into reviewable detection events, and
presents flows, alerts, explanations and experiment results in a security operations console.
A C++ packet decoder is the first part of a native flow extractor that will replace the current
dataset adapter.

The research focus is how flow classifiers behave outside their training conditions: on traffic
from a different network, on features produced by a different extractor, and at realistic alert
volumes.

SentinelAI processes recorded data offline. It is not a real-time intrusion detection system.

## Status

| Component | State |
| --- | --- |
| CSE-CIC-IDS2018 adapter with defect handling (`sentinelai.datasets.cicids2018`) | Implemented, tested |
| Feature schema validation (`sentinelai.schema`) | Implemented, tested |
| Time-blocked and held-out-day splits (`sentinelai.splits`) | Implemented, tested |
| Logistic regression, random forest and LightGBM baselines with isotonic calibration and validation-chosen thresholds (`sentinelai.training`) | Implemented, tested; results below |
| Detection events, severity policy, TreeSHAP attributions (`sentinelai.detection`) | Implemented, tested |
| SQLite event store with analyst review workflow (`sentinelai.store`) | Implemented, tested |
| HTTP API (`sentinelai.api`) | Implemented, tested |
| Console: overview, traffic explorer, alerts, investigation, model evaluation, system (`frontend/`) | Implemented, component tests |
| C++ packet decoder: Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP (`cpp/`) | Implemented, unit-tested, fuzzed in CI |
| C++ capture reader (PCAP, PCAPNG) and bidirectional flow table (`cpp/`) | Implemented, unit-tested, sanitizer builds in CI |
| C++ feature extraction and flow file writer | Planned (Milestone B) |
| Cross-dataset and alert-budget experiments | Planned (Milestone D) |
| Communication graph | Not available: the current data source has no endpoint addresses |

## Architecture

```mermaid
flowchart LR
    S[CSE-CIC-IDS2018<br/>flow files] --> A[Dataset adapter]
    P[PCAP] -.planned.-> X[C++ extractor]
    X -.-> V
    A --> V[Schema validation]
    V --> T[Training, calibration,<br/>thresholds]
    T --> B[(Model bundle)]
    V --> D[Scoring and<br/>event builder]
    B --> D
    D --> DB[(SQLite)]
    DB --> API[FastAPI] --> UI[Console]
    T --> R[Experiment record] --> DB
```

Details: [architecture](docs/architecture.md), [detection policy](docs/detection.md),
[dataset notes](docs/datasets/cse-cic-ids2018.md), [protocol support](docs/protocol-support.md).

## Results

Five days of CSE-CIC-IDS2018 processed flows, 4,390,611 after cleaning and label quarantine
(21.5% attack). Thresholds are chosen on validation; each test partition is scored once. Full
records, including curves, calibration and per-category results, are in
[`experiments/runs/`](experiments/runs/) and in the console's evaluation page.

**Time-blocked split** (60-second blocks; 2,481,861 train, 794,154 validation, 1,114,596 test):

| Model | ROC-AUC | PR-AUC | Threshold | Recall | False-positive rate | MCC |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.9985 | 0.9971 | 0.5 | 0.9424 | 1.60% | 0.932 |
| Random forest | 0.99996 | 0.99994 | 0.5 | 0.9978 | 0.119% | 0.997 |
| LightGBM, isotonic-calibrated | 0.99999+ | 0.99999+ | 0.019 (validation FPR ≤ 0.1%) | 0.99997 | 0.113% | 0.999 |

**Feature ablation**: the same split without `fwd_seg_size_min`, `init_fwd_win_byts` and
`init_bwd_win_byts`. These are the two most important features and their backward-direction
counterpart, and they describe the TCP stacks of the testbed hosts rather than attack behaviour.
LightGBM recall falls to 0.9555 at 0.086% FPR; Bot recall falls from 0.9999 to 0.882 and DoS
recall from 1.0 to 0.961.

**Held-out day**: every flow from 14 February (662,453 benign, 156,668 FTP and SSH brute force) is
test data; training and validation come from the other four days, which contain no brute-force
attacks.

| Model | ROC-AUC | Threshold | Recall | False-positive rate |
| --- | --- | --- | --- | --- |
| Logistic regression | 0.716 | 0.5 | 0.372 | 1.07% |
| Random forest | 0.998 | 0.5 | 0.251 | 0.067% |
| LightGBM, isotonic-calibrated | 0.924 | 0.014 (validation FPR ≤ 0.1%) | 0.252 | 0.051% |

Thresholds chosen on known attacks miss three quarters of an unseen attack type. The random
forest still ranks the unseen attacks well: at a threshold of 0.05 it would have flagged all of
them at 0.97% FPR. The ranking transfers; the operating point does not.

What these numbers do and do not show:

- The time-blocked split puts blocks of the same attack campaign in training and test, so it
  measures recognition of known campaigns on this testbed.
- The ablation shows that part of that performance comes from host fingerprints that would not
  carry over to another network.
- Attack prevalence is far above any production network, so precision does not transfer; the
  false-positive rate is the more portable figure.
- Web attacks have 66 test flows; their per-category figures are not reliable.

## Supported inputs

- CSE-CIC-IDS2018 "Processed Traffic Data for ML Algorithms" CSV files (CICFlowMeter, 80 columns).
- Packet captures: read, decoded and aggregated into flows by the C++ tools (protocols in
  [protocol support](docs/protocol-support.md)), but not yet written as flow files or scored.
  The flow file writer is next..

## Running it

Requirements: Python 3.11 or later with [uv](https://docs.astral.sh/uv/), Node.js 20.19 or later,
about 10 GB of RAM for the full five-day run (one day needs far less), CMake 3.25 or later for the
C++ part.

```bash
uv sync --locked
uv run sentinelai fetch data/manifests/cse-cic-ids2018.toml --out data/raw/cse-cic-ids2018
uv run sentinelai prepare --raw data/raw/cse-cic-ids2018 --out data/processed/cse-cic-ids2018
uv run sentinelai train --processed data/processed/cse-cic-ids2018 --bundle models/baseline \
    --record experiments/runs/local.json --manifest data/manifests/cse-cic-ids2018.toml
uv run sentinelai ingest --bundle models/baseline --db data/console.db \
    --processed data/processed/cse-cic-ids2018 --partition test
uv run sentinelai import-experiment experiments/runs/local.json --db data/console.db
(cd frontend && npm ci && npm run build)
uv run sentinelai serve --db data/console.db --bundle models/baseline
```

The console is then at http://127.0.0.1:8000 and the API documentation at
http://127.0.0.1:8000/docs. `fetch` verifies every file against the SHA-256 in the manifest.

Tests:

```bash
uv run pytest
(cd frontend && npx vitest run)
(cd cpp && cmake --preset dev && cmake --build --preset dev && ctest --preset dev)
```

CI runs these together with Ruff, mypy, a dependency audit, warnings-as-errors and sanitizer C++
builds, and a fuzzing job.

## Security and data handling

- Processes public research datasets and authorised captures only. Packet payloads are never
  stored; the event store holds flow statistics and, for flows that produced an event, their
  feature vector.
- The server binds to localhost. Capture uploads are disabled unless `--allow-uploads` is given,
  and then accept only CSV bodies up to 64 MiB. There is no authentication: do not expose the
  server to a network.
- Model bundles contain LightGBM text models and JSON, not pickle, and are checked against
  recorded SHA-256 digests before loading.
- Raw datasets stay outside the repository because of their size. CSE-CIC-IDS2018 may be
  redistributed with a citation; see [Citing](#citing).

## Documentation

| Document | Contents |
| --- | --- |
| [docs/plan.md](docs/plan.md) | Scope, research questions, methodology, milestones, risks |
| [docs/architecture.md](docs/architecture.md) | Components, interfaces, limits of the offline design |
| [docs/detection.md](docs/detection.md) | Scores, thresholds, verdicts, severity, review states |
| [docs/datasets/cse-cic-ids2018.md](docs/datasets/cse-cic-ids2018.md) | Source, terms, measured defects |
| [docs/research/related-work.md](docs/research/related-work.md) | Prior work behind each research question |
| [docs/workflow.md](docs/workflow.md) | Issue tracking, branching, review, Definition of Done |
| [docs/decisions/](docs/decisions/) | Architecture Decision Records |
| [docs/status.md](docs/status.md) | Current state and next work |
| [docs/journal.md](docs/journal.md) | Engineering journal |

## Citing

Cite the software with [`CITATION.cff`](CITATION.cff) (GitHub shows it as "Cite this
repository"). Results from CSE-CIC-IDS2018 also cite the dataset and its paper:

- A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018) was accessed on 29 November 2026 from
  https://registry.opendata.aws/cse-cic-ids2018.
- I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion
  Detection Dataset and Intrusion Traffic Characterization," ICISSP 2018.

## Licence

The SentinelAI source code is licensed under the [Apache License 2.0](LICENSE). The licence does
not extend to third-party datasets, which keep their publishers' terms, or to models trained on
them. See [ADR-0003](docs/decisions/0003-licensing.md).
