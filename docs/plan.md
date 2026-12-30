# Project plan

Revision 2, 2026-11-29. Changes to scope or research direction are recorded in
`docs/decisions/` and summarised in `docs/journal.md`.

## 1. Problem

Machine-learning NIDS papers frequently report accuracy above 99% on public benchmarks. Those
figures rarely survive contact with a different network. The causes are well documented:

- **Benchmark defects.** Engelen et al. (2021) re-examined the attack simulation, flow
  construction, feature extraction and labelling of CIC-IDS2017. Their abstract reports that
  their corrections reconstruct or relabel more than 20% of the original traffic traces. That
  figure combines flows rebuilt by a corrected feature extractor with flows given new labels; it
  is not a count of label errors alone. Liu et al. (2022) found further errors in CIC-IDS2017
  and in CSE-CIC-IDS2018. Flood et al. (2024) report label leakage through features and millions
  of near-duplicate flows across seven benchmark datasets.
- **Experimental bias.** Random row splits place flows from the same attack session in training
  and test data. Identifier features such as addresses and ports let a model learn the testbed
  instead of the attack. Arp et al. (2022) found pitfalls of this kind to be common in 30 papers
  from top security venues.
- **Base rates.** Benign traffic outnumbers attack traffic by orders of magnitude, so the false
  alarm rate, not the detection rate, limits the usefulness of a detector (Axelsson, 2000).
- **Closed-world assumptions.** A deployed model meets traffic unlike its training data from the
  first day (Sommer and Paxson, 2010).

SentinelAI treats these problems as the object of study. Results are expected to fall well below
headline benchmark figures and will be reported as measured.

## 2. Scope

### In scope for v1.0

- Offline conversion of PCAP and PCAPNG files into bidirectional flow records with a versioned
  schema, using a C++ extractor.
- Label alignment from each dataset's published ground truth to extracted flows, with the
  alignment rate reported.
- Binary detection (attack or benign) and coarse multi-class detection on a shared taxonomy.
- Grouped, temporal and cross-dataset evaluation splits.
- Probability calibration, threshold selection against an alert budget, and abstention.
- Detection events with per-event feature attributions.
- ONNX export of the selected model and a C++ inference path for throughput measurement.
- A read-only API and analyst interface over events produced by the pipeline from replayed,
  labelled captures.

### Out of scope for v1.0

- Payload inspection, TLS interception and signature matching.
- Inline blocking or any form of active response.
- Continuous live monitoring of a production network.
- Deep learning, unless baseline error analysis identifies a gap that it could close.
- Adversarial evaluation beyond the threat model.

### Definition of done for v1.0

A reviewer can clone the repository, fetch the datasets through checksummed scripts, rebuild the
features and models, and reproduce every table in the technical report within the documented
tolerance.

## 3. Research questions

The three directions below are provisional until the related-work review (Phase 1) is complete.
[Related work](research/related-work.md) records what each builds on.

### C1. Generalisation across networks and extractors

Cross-dataset evaluation of flow classifiers has been published before, including on the UQ
NetFlow datasets (Layeghy and Portmann) and on CIC-IDS2017 and CSE-CIC-IDS2018 (D'hooge et al.,
2020). Pinto et al. (2025) showed that the choice of flow exporter changes model performance on
the same captures. Published cross-dataset studies generally change the network and the extractor
at the same time, which confounds the two effects.

- **RQ1.** When a flow classifier is moved to a new environment, how much of the change in
  detection quality comes from the network and how much from the flow extractor?
- **Design.** A 2×2 comparison per dataset pair: {source, target network} × {SentinelAI
  extractor, reference extractor}. NF-v3 (nProbe) serves as the reference extractor. Both
  extractors read the same original PCAPs.
- **Hypothesis H1.** Changing the extractor alone causes a measurable drop in macro-F1, and
  features with exactly specified semantics (packet counts, byte totals, durations) transfer
  better than timing statistics that depend on timeout and direction conventions.
- **Success criterion.** The effect sizes are estimated with confidence intervals tight enough
  to separate them, whichever direction they point.

### C2. Detection under an alert budget

- **RQ2.** For a fixed number of alerts per day at a stated benign traffic rate, how do
  calibration and abstention change recall and the number of flows sent to an analyst?
- **Comparison.** Uncalibrated scores with a 0.5 threshold; uncalibrated scores with a threshold
  tuned for the budget; calibrated scores (Platt and isotonic) with the same budget; calibrated
  scores with an abstention band.
- **Hypothesis H2.** Calibration with abstention reaches higher recall at the same alert budget
  than budget-tuned thresholds on uncalibrated scores, and the gain persists under cross-dataset
  shift.
- **Success criterion.** Recall at budget, analyst load and expected calibration error reported
  for every configuration, in-distribution and shifted.

### C3. Systems cost

- **RQ3.** What throughput, latency and peak memory do the C++ extraction and inference paths
  achieve relative to a Python baseline that produces identical output?
- **Hypothesis H3.** The C++ path sustains at least ten times the Python packet rate on the same
  hardware. The measurement decides; the hypothesis may be rejected.
- **Success criterion.** Benchmarks on documented hardware, repeated runs, output equivalence
  checked before timing.

Explainability (SHAP attributions on tree models) is a supporting capability. It becomes a
research question only if C1 error analysis shows that attributions explain transfer failures.

## 4. Evaluation methodology

- **Splits.** Each dataset is split by attack scenario and time window, never by random rows.
  Flows from one scenario, one host pair session or one capture day stay in one partition.
- **Partitions.** Training, validation (model selection, calibration fitting, threshold choice)
  and a final test partition that is used once per reported configuration.
- **Cross-dataset protocol.** Train and validate on the source dataset only. The target dataset
  is test data; no hyperparameter or threshold may be tuned on it.
- **Feature hygiene.** Addresses, absolute timestamps, flow identifiers and dataset-specific
  constants are excluded from model input. Ports and TTL are evaluated separately because they
  are known to encode testbed configuration.
- **Imbalance.** Class weights first; resampling only if weights fail, and only inside the
  training partition.
- **Metrics.** Precision, recall, F1 and macro-F1, false-positive rate converted to alerts per day
  at stated benign rates, PR-AUC, MCC, expected calibration error, per-class confusion matrices.
  Accuracy is reported only alongside these.
- **Statistics.** At least five seeds per configuration; bootstrap confidence intervals over test
  flows grouped by scenario; paired comparisons between models on the same test partition.
- **Error analysis.** False positives and false negatives sampled per class and inspected at flow
  level before any change to features or models.
- **Records.** Every run stores its git commit, configuration, dataset manifest hashes, feature
  schema version, seed, package versions, hardware and metrics.

## 5. Datasets

Facts marked *unverified* must be checked against the publisher's page during the dataset
assessment before use.

| Dataset | Primary reference | Official source | Notes |
| --- | --- | --- | --- |
| CIC-IDS2017 | Sharafaldin, Lashkari, Ghorbani, ICISSP 2018 | https://www.unb.ca/cic/datasets/ids-2017.html | Five days of testbed traffic, PCAP and CICFlowMeter CSV. Use the corrected labelling of Engelen et al. Licence terms *unverified*. |
| CSE-CIC-IDS2018 | Same group | https://www.unb.ca/cic/datasets/ids-2018.html | Very large captures hosted on AWS. Documented errors (Liu et al., 2022). Milestone A uses the five processed CICFlowMeter CSV files listed in `data/manifests/cse-cic-ids2018.toml`, not the captures. |
| UNSW-NB15 | Moustafa and Slay, MilCIS 2015 | https://research.unsw.edu.au/projects/unsw-nb15-dataset | Synthetic attacks mixed with normal traffic, PCAP and ground-truth table. Free for academic research with citation of the authors' papers; UNSW pages disagree on commercial use. |
| CTU-13 | García et al., Computers & Security 2014 | https://www.stratosphereips.org/datasets-ctu13 | Thirteen botnet scenarios captured on a university network. Licence and PCAP coverage *unverified*. |
| NF-v3 | Sarhan, Layeghy, Portmann et al. | https://staff.itee.uq.edu.au/marius/NIDS_datasets/ | Four datasets re-extracted from their original PCAPs with nProbe into one NetFlow feature set (53 features per the project page). Licence *unverified*; a CC BY 4.0 statement is reported by secondary sources. |
| UGR'16 | Maciá-Fernández et al., Computers & Security 2018 | https://nesg.ugr.es/nesg-ugr16/ | Months of ISP NetFlow. Candidate for temporal experiments after v1.0. |
| MAWI | WIDE project | https://mawi.wide.ad.jp/mawi/ | Anonymised backbone traces without labels. Candidate for estimating alert volume on real benign-dominated traffic. |

### Compatibility of NF-v3 features

A shared feature set does not establish shared semantics. NF-v3 is the strongest available
reference because one tool produced all four datasets, but the following must be checked before
any cross-dataset claim:

- nProbe version and configuration, especially active and idle timeouts, per dataset.
- Capture conditions of the source PCAPs: capture point, duplicated packets, snap length and
  timestamp resolution.
- Label provenance. NF-v3 labels inherit the ground truth of the source datasets, including the
  errors reported by Liu et al. (2022).
- Attack taxonomies, which differ between datasets and need an explicit mapping.
- Missing and sentinel values, and whether zero means "absent" or "measured zero".
- Distribution differences in features that encode environment (TTL, window sizes, ports).

The SentinelAI extractor will not reproduce nProbe output exactly; nProbe is closed-source and
commercially licensed. Compatibility is tested, not assumed: on the same PCAP, flows are matched
by 5-tuple and start time, and per-flow packet counts, byte counts and durations are compared.
The report states the match rate and the distribution of differences.

## 6. Roadmap

Revised 2026-11-29 around functional milestones. Each milestone ends with something that runs end
to end; components improve in later milestones rather than blocking earlier ones.

| Milestone | Delivers | State |
| --- | --- | --- |
| A. Offline detection application | Dataset adapter for CSE-CIC-IDS2018, schema validation, time-blocked splits, logistic regression / random forest / LightGBM baselines, calibration, thresholds, model bundle, detection events, SQLite store, API, console | Implemented; see `docs/status.md` |
| B. Native network processing | libpcap capture reader, bidirectional flow table, feature computation in C++, flow files consumed by the same pipeline; comparison with CICFlowMeter and nProbe features | Decoder, capture reader and flow table implemented; flow files next |
| C. Security monitoring | Traffic explorer, alert investigation, analyst review, system health; streaming replay (architecture stage B) | First versions in A; streaming not started |
| D. Research evaluation | Held-out-day and cross-dataset experiments (C1), alert-budget evaluation (C2), throughput and memory benchmarks (C3), explanation analysis | Held-out-day and feature-ablation runs started |
| E. Complete integration | PCAP → C++ flows → detection → console, tested end to end on public captures | Not started |
| F. Release | Verified demonstration, reproducible installation, screenshots, benchmarks, technical report, archived release | Not started |

Milestones B, C and D proceed in parallel once A exists.

## 7. Risks

| Risk | Likelihood | Impact | Mitigation |
| --- | --- | --- | --- |
| Free compute quotas change | Medium | High | No pipeline step depends on a single platform; every step is resumable |
| Captures exceed free storage | High | High | Process one capture file at a time; keep compressed flow files only |
| Label alignment is inaccurate | Medium | High | Report alignment rate; validate against published flow counts; NF-v3 as fallback for C1 |
| Leakage inflates results | High | High | Grouped and temporal splits; automated leakage tests; identifier features excluded |
| Dataset defects bias conclusions | High | Medium | Corrected labels; documented defects per dataset |
| Decoder memory-safety bugs | Medium | Medium | Bounds-checked reader, sanitizers, fuzzing, differential tests against tshark |
| C1 design already published | Medium | Medium | Full related-work review in Phase 1; reframe as replication if necessary |
| Scope growth | High | Medium | Three research directions; everything else waits for v1.0 |

## 8. Threats to validity

- **External.** Testbed datasets do not represent production networks.
- **Internal.** Label alignment errors, preprocessing choices and seed variance.
- **Construct.** One label per flow cannot represent multi-stage attacks that span many flows.
