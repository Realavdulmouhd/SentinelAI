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

## 2026-11-29 (continued): Milestone A

Changed the development order to vertical slices: a dataset adapter feeds the full pipeline
(training, events, store, API, console) while the C++ extractor is completed separately.

Chose CSE-CIC-IDS2018 for the first slice because its processed files are downloadable from the
official AWS bucket and the UQ, UNB and UNSW hosts were unreachable from the development
environment. Downloaded five days and recorded their SHA-256 digests in a manifest.

Profiling the files found defects not handled by the first adapter draft:

- Every file has exactly 1,048,575 data rows, the Excel row limit minus the header. Friday-16
  ends at 13:48:44, inside the DoS-Hulk window. The files are probably truncated.
- Timestamps use a 12-hour clock without AM/PM: no hour above 12 occurs and afternoon attacks
  appear at hours 1-3. Corrected by adding 12 hours below 08:00.
- Rate columns contain the text `NaN`; the first conversion run failed on it, and the synthetic
  test fixture did not contain it. Both fixed; the fixture now reproduces each measured defect.

First baseline (time-blocked 60-second splits): LightGBM recall 0.99997 at 0.078% test FPR. The
two most important features were `fwd_seg_size_min` and `init_fwd_win_byts`, which describe the
attacking hosts' TCP stacks. Removing those and `init_bwd_win_byts` dropped recall to 0.958 and
raised test FPR to 0.19%, above the 0.1% target that held on validation.

Holding out 16 February entirely gave LightGBM ROC-AUC 0.82 with 99% of that day's benign flows
flagged, and random forest ROC-AUC 0.12, ranking benign above attack. Investigating instead of
reporting it as a generalisation failure showed that 446,386 of the day's 446,653 benign-labelled
flows lie inside the four-minute Hulk window, 99.9% to ephemeral ports: the return direction of
the attack connections, labelled benign. Outside the attack windows the day has about 300 benign
flows. Added a documented quarantine for benign-labelled flows in that window and reran all
experiments; the first results are superseded and not reported.

After the quarantine, holding out 14 February (FTP and SSH brute force, absent from the other
days) gave LightGBM recall 0.252 at 0.051% FPR and ROC-AUC 0.924. The random forest reached
ROC-AUC 0.998 but recall 0.251 at its 0.5 threshold; at 0.05 its recall on that day is 1.0 at
0.97% FPR. On this evidence the ranking of unseen attacks survives better than any threshold
chosen on known ones, which bears directly on C2.

That run first crashed: with no brute-force flows in training, the categorizer had no known
category to score on the test day and `predict` returned a one-dimensional array. The record now
lists unseen categories instead; regression test
`test_training_reports_categories_unseen_in_training`.

Started Milestone B in parallel on separate branches: the libpcap capture reader (#4), checked
against the tcpdump project's 831 public test captures under ASan and UBSan (480 read, 351
rejected for unsupported link types, no failures), and the bidirectional flow table (#5). The
flow table keeps a flow open after both FINs so that trailing acknowledgements do not become
separate flows.
