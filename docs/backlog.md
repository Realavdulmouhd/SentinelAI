# Initial backlog

Seed list for the Jira `SAI` project. Jira assigns its own keys on import; after import this file
is deleted and Jira becomes the only backlog.

## Epic: Project establishment (Phase 0)

| Item | Type | Acceptance criteria |
| --- | --- | --- |
| Configure repository | Task | Public, Apache-2.0, `main` default and protected, description and topics set, private vulnerability reporting and secret scanning enabled |
| Configure Jira, Confluence and GitHub integration | Task | Project `SAI` with Scrum board; GitHub for Jira connected; a commit containing an issue key appears on that issue |
| Python and C++ project skeletons | Task | Installable package with one tested module; CMake project with one tested library; builds from a clean checkout |
| Continuous integration | Task | Lint, type check, tests, C++ warnings-as-errors build, sanitizer build and fuzz smoke run on every pull request, with least-privilege permissions |
| Verify remote build environments | Spike | Python and C++ build and tests run on Cloud Shell and Kaggle; findings recorded |

## Epic: Research and requirements (Phase 1)

| Item | Type | Acceptance criteria |
| --- | --- | --- |
| Related-work review | Spike | Every entry in `docs/research/related-work.md` read in full; C1 and C2 novelty search recorded |
| Dataset assessment | Spike | Licence, size, capture method, classes and known defects confirmed from official pages for each candidate |
| Threat model | Story | Data-flow diagram with trust boundaries; threats to capture input, models, event store and API; mitigations linked to issues |
| System requirements | Story | Functional and non-functional requirements with measurable thresholds |

## Epic: Data engineering (Phase 2)

| Item | Type | Acceptance criteria |
| --- | --- | --- |
| Feature specification v1 | Story | Each feature defined with unit, direction convention, timeout dependence and edge cases |
| Dataset manifests and fetch script | Story | Checksummed downloads; mismatch fails the run |
| Flow file validation | Story | Rejects schema version mismatch, wrong types, NaN, negative durations, row-count mismatch |
| Leakage-resistant split builder | Story | Grouped, temporal and cross-dataset partitions; test proves no group crosses partitions |
| NF-v3 audit | Spike | Timeouts, missing values, label mapping and taxonomy differences documented per dataset |

## Epic: Detection baseline (Phase 3)

| Item | Type | Acceptance criteria |
| --- | --- | --- |
| Experiment record format | Task | Record schema validated by a test |
| Baseline models on NF-v3 | Story | LR, RF, LightGBM; five seeds; grouped splits; confidence intervals |
| Alert-volume evaluation | Story | False-positive rate converted to alerts per day; threshold curves |

## Epic: Flow extraction (Phase 4)

| Item | Type | Acceptance criteria |
| --- | --- | --- |
| Packet decoder | Story | Every row of the protocol support matrix implemented and tested; fuzzed in CI |
| Capture reader | Story | Reads PCAP and PCAPNG through libpcap; records link type, snap length, precision |
| Flow table | Story | Bidirectional aggregation, active and idle expiry, memory bound enforced and tested |
| Flow file writer | Story | Atomic write of CSV and metadata per the file contract |
| Differential test against tshark and Zeek | Story | Per-flow packet and byte agreement rate reported on a public capture |
| Label alignment for CIC-IDS2017 and UNSW-NB15 | Story | Alignment rate and ambiguous-flow count reported |
