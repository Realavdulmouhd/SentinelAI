# CSE-CIC-IDS2018 processed flows

## Source

- Publisher: Canadian Institute for Cybersecurity (CIC), University of New Brunswick, with the
  Communications Security Establishment.
- Paper: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion
  Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
- Distribution: AWS Open Data Registry, https://registry.opendata.aws/cse-cic-ids2018/, bucket
  `s3://cse-cic-ids2018/`, prefix `Processed Traffic Data for ML Algorithms/`.
- Files used: five daily CICFlowMeter CSV files listed with sizes and SHA-256 digests in
  [`data/manifests/cse-cic-ids2018.toml`](../../data/manifests/cse-cic-ids2018.toml).
- Retrieved: 2026-11-29.

## Terms

The registry entry asks users to cite the dataset as "A Realistic Cyber Defense Dataset
(CSE-CIC-IDS2018)", accessed from the registry URL. The publisher's page,
https://www.unb.ca/cic/datasets/ids-2018.html, lets anyone redistribute, republish and mirror the
dataset in any form, provided any use or redistribution cites the dataset and links to its AWS
listing. Derived values, such as the static console's, may therefore be published with this
citation:

- A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018) was accessed on 29 November 2026 from
  https://registry.opendata.aws/cse-cic-ids2018.
- I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion
  Detection Dataset and Intrusion Traffic Characterization," ICISSP 2018.

Raw and processed files stay out of the repository because of their size.

## Files and content

| File | Attack labels present |
| --- | --- |
| Wednesday-14-02-2018 | FTP-BruteForce, SSH-Bruteforce |
| Thursday-15-02-2018 | DoS attacks-GoldenEye, DoS attacks-Slowloris |
| Friday-16-02-2018 | DoS attacks-SlowHTTPTest, DoS attacks-Hulk |
| Thursday-22-02-2018 | Brute Force -Web, Brute Force -XSS, SQL Injection |
| Friday-02-03-2018 | Bot |

Each file has 80 columns: destination port, protocol, timestamp, 76 CICFlowMeter statistics and
a label. No file carries source or destination addresses; the Tuesday 20-02 file, not used here,
adds them.

## Measured defects

Measured on the files above with `sentinelai prepare`; counts are in the experiment record.

| Defect | Evidence | Handling |
| --- | --- | --- |
| Every file has exactly 1,048,575 data rows | With the header this is 1,048,576, the row limit of Microsoft Excel worksheets. The Friday-16 file ends at 13:48:44, inside the DoS-Hulk attack window. | Treated as probable truncation. Days are incomplete, and daily totals must not be read as full-day traffic. |
| 12-hour timestamps without AM/PM | No hour from 13 to 23 occurs; hours 1–7 contain afternoon activity. After correction, attack windows fall at 10:12–10:58 (SlowHTTPTest) and 13:45–13:48 (Hulk) on Friday-16. | Hours below 08 are moved forward by 12 hours. |
| Repeated header row | One mid-file header in Friday-16. | Dropped. |
| `Infinity` and `NaN` text in rate columns | Up to 8,027 rows per file. | Rows dropped and counted. |
| Negative flow durations | 5 rows (Wednesday-14) and 9 rows (Thursday-22). | Rows dropped and counted. |
| Exact duplicate rows | 225,625 in Wednesday-14 and 147,586 in Friday-16. | Removed before splitting, so no identical row appears in two partitions. |
| `-1` in `Init Fwd Win Byts` and `Init Bwd Win Byts` | Hundreds of thousands of rows. | Kept: CICFlowMeter writes -1 when no packet was seen in that direction. |
| Label spelling `Infilteration` | As published. | Mapped explicitly. |
| Return-direction attack flows labelled benign | On Friday-16, 446,386 of 446,653 benign-labelled flows (99.94%) fall inside the DoS-Hulk window, 99.9% of them to ephemeral ports. Outside the attack windows the day has about 300 benign flows. | Quarantined: benign-labelled flows on 2018-02-16 between 13:45:00 and 13:49:00 are removed and counted (`QUARANTINE` in the adapter). |
| Other label errors | Reported for this dataset by Liu et al., IEEE CNS 2022. | Not corrected here. Results inherit the remaining published labels. |

## Use in SentinelAI

- Category mapping: `brute_force` (FTP, SSH), `dos`, `web_attack` (web brute force, XSS, SQL
  injection), `bot`. Defined in `sentinelai.datasets.cicids2018.CATEGORY_BY_LABEL`.
- Model input excludes `dst_port` and `timestamp`, which encode the testbed's attack schedule.
- Splits: 60-second blocks assigned whole to train, validation or test (`sentinelai.splits`).
  Blocks of one attack campaign reach several partitions, so results describe detection of known
  campaigns on this testbed, not generalisation to other networks.
- After quarantine, Friday-16 contributes almost only DoS flows, so its benign traffic cannot be
  evaluated; held-out-day experiments use other days.
- Base rate: attacks make up 21.5% of the 4,390,611 cleaned flows, far above any production
  network. Precision measured here does not transfer; false-positive rate is the more portable
  figure.
