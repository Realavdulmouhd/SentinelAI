# Project status

Updated 2026-11-29.

**Phase:** 0, project establishment.

## Done

- Repository foundation on `main`: plan, architecture, protocol support matrix, ADR-0001 to
  ADR-0003, related-work list, workflow, Apache-2.0 licence.

## In review

- `build/project-skeleton`: Python package with dataset manifest verification; C++ project with
  a bounds-checked byte reader; CI for lint, types, tests, warnings-as-errors builds, sanitizers
  and dependency audit.

## Findings

- TOML basic strings decode escape sequences, so a manifest path written as `"a\b"` arrives as
  `a` followed by a backspace. The manifest parser now rejects control characters in paths, with
  a regression test.

## Pending decisions

- Jira and Confluence site creation; backlog import.

## Blockers

None.

## Next

1. Merge the project skeleton.
2. Configure branch protection with the CI checks as required status checks.
3. Import the backlog into Jira and delete `docs/backlog.md`.
4. Packet decoder: Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP, with a libFuzzer target in CI.
