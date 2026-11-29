# Project status

Updated 2026-11-29.

**Milestone:** A (offline detection application) in review; B (native network processing) in
progress.

## On `main`

- Plan, architecture, ADRs, protocol support, workflow, licence.
- Python package skeleton with dataset manifest verification; CI.
- C++ bounds-checked reader and packet decoder (Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP),
  fuzzed in CI.

## In review

| Branch | Contents |
| --- | --- |
| `feat/offline-detection-app` | CSE-CIC-IDS2018 adapter with defect handling and label quarantine; schema validation; time-blocked and held-out-day splits; LR, RF and LightGBM baselines with isotonic calibration and validation-chosen thresholds; model bundles with integrity checks; detection events with TreeSHAP attributions; SQLite store with review workflow; FastAPI service; React console; static export and manual Pages workflow; end-to-end tests |
| `feat/capture-reader` (#4) | libpcap capture reader, `sentinel-decode-stats`, tcpdump corpus check under sanitizers in CI |
| `feat/flow-table` (#5, stacked on #4) | Bidirectional flow table with idle and active expiry, FIN handling and LRU eviction |

## Research findings so far

- CSE-CIC-IDS2018 processed files: probable truncation at the Excel row limit, 12-hour
  timestamps without AM/PM, and return-direction DoS-Hulk flows labelled benign (446,386 rows,
  quarantined). Details in `docs/datasets/cse-cic-ids2018.md`.
- Time-blocked results are near-perfect and depend partly on TCP-stack features that fingerprint
  the testbed's hosts; removing them reduces LightGBM recall from 0.99997 to 0.9555.
- Holding out 14 February (brute force absent from training) drops LightGBM recall to 0.252 at
  0.051% FPR; the random forest still ranks those flows well (ROC-AUC 0.998), so the threshold,
  not the ranking, fails to transfer.

## Pending decisions

- CSE-CIC-IDS2018 redistribution terms (blocks the public static console).
- Jira project creation and backlog import.

## Blockers

- The development environment cannot reach unb.ca, research.unsw.edu.au or the UQ dataset host,
  so dataset terms and other datasets need manual retrieval.

## Next

1. Flow file writer and `sentinel-flows CAPTURE` producing the architecture's flow file contract.
2. Python adapter for extractor flow files; score captures end to end.
3. Per-flow comparison against tshark and Zeek on public captures.
4. Leave-one-day-out evaluation over all days; first alert-budget experiment (C2).
5. Browser end-to-end test of the console in CI.
