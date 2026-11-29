# ADR-0003: Apache License 2.0 for source code; datasets and models excluded

- Status: Accepted
- Date: 2026-11-29

## Context

SentinelAI publishes source code, and later experiment records, a technical report and possibly
trained models. It depends on third-party libraries and processes third-party datasets whose terms
the project does not control.

## Options

- MIT: permissive and short; no explicit patent grant.
- Apache-2.0: permissive; explicit patent licence and patent-retaliation clause; requires
  preservation of notices.
- GPL-3.0: copyleft; would restrict how others combine the code with permissively licensed or
  proprietary work, which reduces reuse by research groups.

## Decision

The source code is licensed under Apache-2.0.

## Dependency compatibility

| Component | Licence | Use | Compatible |
| --- | --- | --- | --- |
| libpcap | BSD-3-Clause | Linked | Yes |
| Catch2 | BSL-1.0 | Test-only | Yes |
| ONNX Runtime | MIT | Linked (stage C) | Yes |
| scikit-learn, pandas, NumPy | BSD-3-Clause | Python dependency | Yes |
| LightGBM, SHAP, FastAPI | MIT | Python dependency | Yes |
| tshark, Zeek | GPL-2.0-or-later, BSD-3-Clause | External tools for differential tests, not linked or distributed | No effect |

Each dependency's licence is checked again when it is added.

## Scope of the licence

- **Datasets.** Not covered and not redistributed. Each keeps its publisher's terms. The
  repository holds only manifests (URLs, checksums, citation requirements) and scripts that
  download from official sources. UNSW-NB15, for example, is granted for academic research use
  with citation of the authors' papers.
- **Derived data.** Extracted flow files are derived from the datasets and are not published
  until each dataset's terms have been confirmed to allow it.
- **Trained models.** Models trained on restricted datasets may carry those restrictions. They
  are not released without a per-dataset review, recorded in the model card.
- **Captures from the author's own networks.** Never published; they may contain third-party
  metadata.

## Revisit when

- A dependency with copyleft or non-commercial terms is proposed.
- The project prepares a release that includes data or model artifacts.
