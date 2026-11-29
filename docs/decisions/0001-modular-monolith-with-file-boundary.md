# ADR-0001: Modular monolith with a file boundary between C++ and Python

- Status: Accepted
- Date: 2026-11-29

## Context

SentinelAI is designed as a C++ flow extractor feeding a Python modelling stack. The research
questions operate on recorded captures. Development and reproduction run on free, intermittently
available compute, including notebook platforms without persistent state.

## Options

1. Separate services (extractor, scorer, API) communicating over HTTP or a message queue.
2. One repository; Python calls the C++ code in-process through pybind11.
3. One repository; the C++ executable writes flow files with a versioned schema and run
   metadata, which Python validates and reads.

## Decision

Option 3, with the file contract defined in [architecture](../architecture.md#2-flow-file-contract).

## Reasons

- The C++ and Python builds, tests and CI jobs stay independent.
- Every intermediate result can be inspected, checksummed and reproduced.
- Batch processing of recorded captures does not need a running consumer.
- Services add deployment, networking and failure handling that no research question requires.
- pybind11 couples the Python environment to a compiled extension and complicates builds on
  notebook platforms.

## Consequences

- Text serialisation costs CPU and disk compared with a binary format. Flow records are small
  relative to the packets they summarise, so this cost is expected to be minor; the C3 benchmarks
  will measure it.
- No streaming, no backpressure and no partial recovery in stage A. The architecture document
  lists these limits and the stage B design that removes them.
- Floating-point formatting must round-trip exactly, and timestamps must be integers, or the
  boundary introduces silent error.

## Revisit when

- Parsing flow files exceeds 20% of end-to-end batch time in the C3 benchmarks: move to Parquet
  or Arrow IPC first, in-process bindings second.
- Stage B begins: add the newline-delimited streaming output alongside the file output.
