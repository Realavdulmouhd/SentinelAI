# Project status

Updated 2026-11-29.

**Phase:** 0, project establishment.

## Merged to `main`

- Plan, architecture, protocol support matrix, ADR-0001 to ADR-0003, related work, workflow,
  Apache-2.0 licence.

## In review

- PR #1 (`build/project-skeleton`):
  - `sentinelai.manifest`: manifest parsing and size/SHA-256 verification; 26 unit tests.
  - `sentinel::ByteReader`: bounds-checked big-endian reader; 6 unit tests.
  - CI: Ruff, mypy and pytest on Python 3.11 and 3.13; dependency audit; GCC and Clang builds
    with warnings as errors; ASan/UBSan build.
  - Documentation corrections separating implemented from planned components.
- `feat/packet-decoder`, stacked on PR #1:
  - `sentinel::decode_ethernet`: rows marked implemented in the protocol support matrix; 19 test
    cases under GCC, Clang and ASan/UBSan.
  - libFuzzer target and a 60-second fuzzing job in CI.

## Planned next

1. Capture reader on libpcap: PCAP and PCAPNG input, link type and timestamp precision checks.
2. Branch protection on `main` with the CI checks required.
3. Jira project `SAI`; backlog import; removal of `docs/backlog.md`.

## Open questions

- Unit of "traffic traces" in Engelen et al. (2021); requires the full text.
- Licence terms of CIC-IDS2017, CTU-13 and NF-v3; require the publishers' pages.

## Blockers

None.
