# Project status

Updated 2026-11-29.

**Phase:** 0, project establishment.

## Implemented

- `sentinelai.manifest`: dataset manifest parsing and size/SHA-256 verification; 26 unit tests.
- `sentinel::ByteReader`: bounds-checked big-endian reader; 6 unit tests, run under ASan and
  UBSan.
- CI: Ruff, mypy, pytest on Python 3.11 and 3.13; dependency audit; GCC and Clang builds with
  warnings as errors; sanitizer build.

## In review

- PR #1 (`build/project-skeleton`): the items above, plus documentation corrections separating
  implemented from planned components.

## Planned next

1. Packet decoder for Ethernet, 802.1Q/802.1ad, IPv4, IPv6, TCP, UDP and ICMP, with a libFuzzer
   target in CI.
2. Branch protection on `main` with the CI checks required.
3. Jira project `SAI`; backlog import; removal of `docs/backlog.md`.

## Open questions

- Unit of "traffic traces" in Engelen et al. (2021); requires the full text.
- Licence terms of CIC-IDS2017, CTU-13 and NF-v3; require the publishers' pages.

## Blockers

None.
