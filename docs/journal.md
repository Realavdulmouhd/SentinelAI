# Engineering journal

## 2026-11-29

Created the repository. No earlier SentinelAI commits, files or notes exist; the history starts
on this date.

Reviewed the first draft of the plan before publication. Corrections:

- The draft said CIC-IDS2017 has labelling errors "affecting more than 20% of traces". The
  Engelen et al. abstract says their corrections reconstruct or relabel more than 20% of traffic
  traces. That figure mixes flow reconstruction with relabelling, and the plan now says so.
- The draft treated NF-v3 as a common schema for cross-dataset work. A shared feature list does
  not establish shared semantics, and the SentinelAI extractor cannot reproduce nProbe output.
  The plan now lists the properties to audit and a per-flow comparison on shared fields.
- Cross-dataset studies already exist (D'hooge et al. 2020; Layeghy and Portmann 2022), so
  cross-dataset evaluation alone is not a contribution. C1 now separates the network effect from
  the extractor effect, building on Pinto et al. 2025.
- The architecture now states what the offline design cannot do, including the lower bound that
  flow timeouts place on detection latency, and defines entry criteria for streaming and
  in-process stages.
- Development-platform quota figures were removed from the plan.

Added the Python package, the C++ project and CI. Testing the manifest parser showed that TOML
basic strings decode escape sequences: a path written as `"a\b"` arrives as `a` followed by a
backspace, and the parser accepted it. Paths containing control characters are now rejected;
regression test `test_rejects_control_characters_in_path`.

Documentation described the extractor and decoder in the present tense although neither existed.
README, architecture, ADRs and security policy now distinguish implemented components from
planned ones.

Implemented the packet decoder against the protocol support matrix. Two decisions worth
recording:

- Lengths come from header fields, never from captured bytes. Captured bytes can be fewer
  (snap length) or more (Ethernet padding to 60 bytes) than the datagram, and both cases have
  tests.
- A frame whose header fields claim more bytes than the wire length is malformed, not truncated.
  Truncation is reserved for headers cut off by the capture.

The first draft skipped the TCP header remainder as if 14 bytes had been read instead of 16; it
was caught in code review before the first build. Re-introducing the bug fails five test cases,
which confirms the suite covers it. A 120-second local fuzzing run
(71 million inputs) found no crashes, sanitizer reports or invariant violations.
