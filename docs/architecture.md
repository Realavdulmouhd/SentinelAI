# Architecture

Revision 3, 2026-11-29. Design specification. Implementation status is tracked in the component
table below and in [status](status.md).

## 1. Structure

SentinelAI is one repository containing a C++ project (`cpp/`) and a Python package
(`src/sentinelai/`). They exchange data through versioned flow files
([ADR-0001](decisions/0001-modular-monolith-with-file-boundary.md)).

```mermaid
flowchart LR
    subgraph CPP["C++: sentinel-flow"]
        R[Capture reader<br/>libpcap] --> D[Packet decoder]
        D --> T[Flow table]
        T --> F[Feature computation]
    end
    F -->|flows.csv + flows.meta.json| V
    subgraph PY["Python: sentinelai"]
        V[Schema validation] --> L[Label alignment]
        L --> S[Split builder]
        S --> M[Training and calibration]
        M --> E[Evaluation]
        M --> X[ONNX export]
        M --> A[Event builder]
        A --> DB[(SQLite)]
        DB --> API[Read-only API] --> UI[Analyst interface]
    end
    X -.->|stage C| I[C++ inference]
    F -.->|stage C| I
```

| Component | Language | Responsibility | State |
| --- | --- | --- | --- |
| Capture reader | C++ | Read PCAP and PCAPNG through libpcap; report link type, snap length and timestamp precision | Implemented (`sentinel::CaptureReader`) |
| Packet decoder | C++ | Decode supported headers from untrusted bytes ([protocol support](protocol-support.md)) | Implemented ([protocol support](protocol-support.md)) |
| Flow table | C++ | Bidirectional aggregation keyed by canonical 5-tuple; active and idle expiry; bounded memory | Implemented (`sentinel::FlowTable`); file output planned |
| Feature computation | C++ | Per-flow features defined in the feature specification | Planned |
| Dataset adapter | Python | Convert published flow files (CSE-CIC-IDS2018) into the schema; report cleaning counts | Implemented (`sentinelai.datasets.cicids2018`) |
| Dataset manifest verification | Python | Check downloaded files against recorded sizes and SHA-256 digests | Implemented |
| Schema validation | Python | Reject files whose schema version, column types or value ranges are wrong | Implemented for the CICFlowMeter schema (`sentinelai.schema`) |
| Label alignment | Python | Map dataset ground truth to flows; report unmatched and ambiguous flows | Planned (processed CSE-CIC-IDS2018 files carry labels already) |
| Split builder | Python | Grouped, temporal and cross-dataset partitions | Time-blocked and held-out-day splits implemented; cross-dataset planned |
| Training, calibration, evaluation | Python | Models, calibrators, thresholds, metrics, experiment records | Implemented (`sentinelai.training`, `sentinelai.evaluation`) |
| Event builder | Python | Detection events with score, verdict, attributions and model version | Implemented (`sentinelai.detection`) |
| Event store | Python, SQLite | Runs, flows, events, reviews and experiments with numbered migrations | Implemented (`sentinelai.store`) |
| API | Python | FastAPI routes under `/api/v1`, OpenAPI at `/docs` | Implemented (`sentinelai.api`) |
| Console | TypeScript | React interface over the API or a static snapshot | Implemented (`frontend/`) |

Until the C++ extractor produces flow files, the dataset adapter feeds the pipeline in its place.
Both produce frames that pass the same schema validation, so the detector, store, API and console
do not change when the extractor replaces the adapter. The extractor's flows will not match
CICFlowMeter's feature definitions exactly; models trained on CICFlowMeter features must be
retrained or evaluated for transfer before they score extractor output.

## 2. Flow file contract

Each extractor run writes two files:

- `flows.csv`: one header row, then one row per completed flow, in order of flow completion.
- `flows.meta.json`: schema version, extractor version and build, input file name and SHA-256,
  link type, snap length, timestamp precision, timeout configuration, packet and flow counters
  (decoded, unsupported, malformed, truncated), row count and SHA-256 of `flows.csv`.

Rules:

- Both files are written under temporary names and renamed into place after the metadata is
  complete. A missing or mismatched metadata file means the run is incomplete, and Python
  refuses the data.
- Timestamps are integer microseconds or nanoseconds since the Unix epoch, as recorded by the
  capture; the metadata states which. Floating-point timestamps are not used.
- Counters, byte totals and durations are integers. Derived statistics are written with enough
  digits to round-trip a double.
- Any change to a column's meaning increments the schema major version.

## 3. Limits of the offline design

Stage A is a batch design. It will:

- process recorded captures of any size one file at a time, with memory bounded by the number of
  concurrently active flows rather than the size of the capture;
- reproduce identical output from identical input and configuration;
- score flows after extraction and produce detection events for later review.

It will not:

- detect anything while traffic is being captured;
- detect an attack before the attack's flows expire. A flow is emitted when its idle or active
  timeout fires or the connection terminates, so detection latency is bounded below by the
  timeout configuration, independent of model speed;
- recover partial results from a crashed run (the run is repeated instead);
- apply backpressure, because no consumer runs alongside the producer;
- guarantee capture completeness. Packet loss at the capture point is invisible to the extractor
  except through TCP sequence gaps, which are counted but not repaired.

These limits do not affect the research questions, which all operate on recorded data.

## 4. Progression to near-real-time detection

Three stages. Each stage is entered only when its criteria are met and measured.

| Stage | Data path | Entry criteria |
| --- | --- | --- |
| A. Offline | PCAP file → flow files → batch scoring | Initial target |
| B. Streaming replay | Extractor writes completed flows as newline-delimited records to a pipe or Unix socket; a Python scorer consumes them | Extractor sustains a documented packet rate on replayed captures; scorer keeps up at the same rate; end-to-end latency measured from flow completion to event |
| C. In-process inference | Extractor scores completed flows with ONNX Runtime and emits events; Python consumes events only | ONNX scores match Python scores within a stated tolerance on the test partition; C++ path outperforms stage B on throughput or latency |

Stage B constraints that stage A must not preclude:

- A pipe gives backpressure for free: when the scorer falls behind, the extractor blocks on write.
  For live capture this moves loss to the kernel capture buffer, where libpcap reports drop
  counts; those counts must be surfaced as health metrics.
- Each record carries the schema version and a monotonically increasing sequence number, so the
  consumer can detect gaps and reordering.
- Records are emitted in completion order, not start order. Consumers must not assume temporal
  ordering by flow start.
- Restart after a crash replays from the last fully processed capture file; per-packet
  checkpointing is not planned.
- Early-flow features (statistics over the first N packets) are the only way to detect before
  flow expiry. They are a candidate research extension, not part of v1.0.

SentinelAI is described as a near-real-time system only after stage B or C has been measured on
replayed traffic at a stated rate.

## 5. Technology choices

| Concern | Choice | Reason |
| --- | --- | --- |
| C++ standard | C++20 | `std::span`, designated initialisers, concepts; supported by GCC 13 and Clang 18 |
| Build | CMake ≥ 3.25 with presets | Widely understood; presets encode warning and sanitizer builds |
| Capture input | libpcap | Reads PCAP and PCAPNG; BSD licence; available on every target platform |
| Decoding | Project code ([ADR-0002](decisions/0002-packet-decoding.md)) | Narrow protocol set with exact semantics control |
| C++ tests | Catch2 v3 | Packaged by major distributions; Boost Software License |
| C++ checks | `-Wall -Wextra -Wpedantic -Wconversion -Werror`, ASan, UBSan, libFuzzer | The decoder parses untrusted input |
| Python | ≥ 3.11, `pyproject.toml`, uv lock file | `tomllib` in the standard library; reproducible environments |
| Python checks | Ruff, mypy (strict), pytest | Standard and fast |
| Models | scikit-learn, LightGBM | Strong tabular baselines on CPU |
| Calibration | scikit-learn calibration | Platt scaling and isotonic regression |
| Attribution | SHAP TreeExplainer | Exact attributions for tree ensembles |
| Inference | ONNX Runtime (stage C) | Runs exported tree models from C++ |
| Event store | SQLite | No server; adequate for replayed volumes |
| Interface | FastAPI read API; interface technology decided in Phase 6 | Small surface, typed models |

Dependencies are added when the code that needs them is written, not before.
