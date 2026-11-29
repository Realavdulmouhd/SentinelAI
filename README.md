# SentinelAI

SentinelAI is a flow-level network intrusion detection research system. A C++ extractor turns
packet captures into bidirectional flow records with a documented feature schema. Python
components train and evaluate classifiers on those records and emit detection events with
calibrated scores and feature attributions.

The research question behind the project is how flow classifiers behave outside the conditions
they were trained in: on traffic from a different network, on features produced by a different
extractor, and at the alert volumes a real monitoring team would face.

## Status

Phase 0, project establishment. The repository contains build infrastructure, a dataset manifest
verifier and the first decoder primitive; no extraction or detection code exists yet. The system
processes recorded captures offline; it is not a real-time intrusion detection system, and the
[architecture document](docs/architecture.md) states the conditions it must meet before it can be
described as near-real-time.

| Document | Contents |
| --- | --- |
| [docs/plan.md](docs/plan.md) | Scope, research questions, methodology, datasets, roadmap, risks |
| [docs/architecture.md](docs/architecture.md) | Components, interfaces, limits of the offline design, progression criteria |
| [docs/research/related-work.md](docs/research/related-work.md) | Prior work behind each research question |
| [docs/workflow.md](docs/workflow.md) | Issue tracking, branching, review and Definition of Done |
| [docs/decisions/](docs/decisions/) | Architecture Decision Records |
| [docs/status.md](docs/status.md) | Current phase, open work, blockers |
| [docs/journal.md](docs/journal.md) | Engineering journal |

## Build and test

Requirements: Python 3.11 or later with [uv](https://docs.astral.sh/uv/); CMake 3.25 or later,
Ninja, and GCC 13 or Clang 18. Catch2 3.4 is used if installed, otherwise fetched at configure
time.

```bash
uv sync --locked
uv run pytest
```

```bash
cd cpp
cmake --preset dev
cmake --build --preset dev
ctest --preset dev
```

The `ci` preset adds `-Werror`; the `sanitize` preset builds with AddressSanitizer and
UndefinedBehaviorSanitizer. [CI](.github/workflows/ci.yml) runs both, together with Ruff, mypy
and a dependency audit, on every pull request.

## Data handling

SentinelAI processes public research datasets and traffic captured on networks the author owns or
is authorised to monitor. The extractor records flow metadata and does not retain packet payloads.
Datasets are never committed to this repository; `data/manifests/` will record their sources and
checksums.

## Licence

The SentinelAI source code is licensed under the [Apache License 2.0](LICENSE). The licence does
not extend to third-party datasets, which keep their publishers' terms, or to models trained on
them. See [ADR-0003](docs/decisions/0003-licensing.md).
