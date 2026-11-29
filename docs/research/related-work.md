# Related work

Status: bibliographic details verified against publisher or index pages on 2026-11-29. Entries
marked **abstract** have been reviewed only at abstract level; claims drawn from them must be
checked against the full text before use in the report.

## Evaluation practice in ML-based intrusion detection

- R. Sommer, V. Paxson. *Outside the Closed World: On Using Machine Learning for Network
  Intrusion Detection.* IEEE S&P 2010, pp. 305–316. doi:10.1109/SP.2010.25. **abstract.**
  Argues that intrusion detection differs from other ML applications in ways that make it
  harder; offers guidelines for anomaly detection research.
- S. Axelsson. *The Base-Rate Fallacy and the Difficulty of Intrusion Detection.* ACM TISSEC
  3(3), 2000, pp. 186–205. doi:10.1145/357830.357849. **abstract.** The false alarm rate, not
  the detection rate, limits detector usefulness at realistic base rates. Foundation for C2.
- D. Arp et al. *Dos and Don'ts of Machine Learning in Computer Security.* USENIX Security 2022,
  pp. 3971–3988. **abstract.** Ten pitfalls across the ML workflow, found to be common in 30
  papers from top venues.
- F. Pendlebury et al. *TESSERACT: Eliminating Experimental Bias in Malware Classification across
  Space and Time.* USENIX Security 2019, pp. 729–746. **abstract.** Temporal and spatial bias in
  evaluation; constraints that remove them. Malware domain; the temporal constraints carry over to
  flow classification.
- G. Apruzzese, P. Laskov, J. Schneider. *SoK: Pragmatic Assessment of Machine Learning for
  Network Intrusion Detection.* IEEE EuroS&P 2023, pp. 592–614.
  doi:10.1109/EuroSP57164.2023.00042. **abstract.** Re-evaluates methods across configurations,
  adversarial scenarios and four hardware platforms, with a practitioner study. Closest prior work
  to C3.

## Dataset quality

- G. Engelen, V. Rimmer, W. Joosen. *Troubleshooting an Intrusion Detection Dataset: the
  CICIDS2017 Case Study.* IEEE SPW (WTMC) 2021, pp. 7–12. doi:10.1109/SPW53761.2021.00009.
  **abstract.** Reports errors in attack simulation, feature extraction, labelling and
  benchmarking; regenerates the dataset with a modified CICFlowMeter; states that more than 20%
  of original traffic traces are reconstructed or relabelled. The unit behind "traffic traces"
  must be confirmed in the full text.
- L. Liu, G. Engelen, T. Lynar, D. Essam, W. Joosen. *Error Prevalence in NIDS Datasets: A Case
  Study on CIC-IDS-2017 and CSE-CIC-IDS-2018.* IEEE CNS 2022, pp. 254–262.
  doi:10.1109/CNS56114.2022.9947235. **abstract.** Previously unreported errors in attack
  orchestration, feature generation, documentation and labelling; recreated datasets and labelling
  code (https://github.com/GintsEngelen/CNS2022_Code).
- M. Lanvin et al. *Errors in the CICIDS2017 Dataset and the Significant Differences in Detection
  Performances It Makes.* CRiSIS 2022. doi:10.1007/978-3-031-31108-6_2. **abstract.** Packet
  misordering, duplication and unlabelled attacks.
- R. Flood, G. Engelen, D. Aspinall, L. Desmet. *Bad Design Smells in Benchmark NIDS Datasets.*
  IEEE EuroS&P 2024, pp. 658–675. **abstract.** Six "data design smells" across seven datasets,
  including label leakage through features and near-duplicate flows.

## Cross-dataset generalisation and flow extraction (C1)

- L. D'hooge, T. Wauters, B. Volckaert, F. De Turck. *Inter-dataset Generalization Strength of
  Supervised Machine Learning Methods for Intrusion Detection.* Journal of Information Security
  and Applications 54, 2020, 102564. doi:10.1016/j.jisa.2020.102564. **abstract.** Twelve
  supervised algorithms trained on CIC-IDS2017 and tested on CSE-CIC-IDS2018 for shared attack
  classes.
- M. Sarhan, S. Layeghy, M. Portmann. *Towards a Standard Feature Set for Network Intrusion
  Detection System Datasets.* arXiv:2101.11315. **abstract.** NetFlow v9 feature set extracted
  with nProbe across several datasets (the v2 datasets).
- S. Layeghy, M. Portmann. *On Generalisability of Machine Learning-based Network Intrusion
  Detection Systems.* arXiv:2205.04112, 2022. **abstract.** Trains on one NF-v2 dataset and tests
  on the other three; does not investigate the causes of the performance loss.
- D. Pinto, J. Vitorino, E. Maia, I. Amorim, I. Praça. *Flow Exporter Impact on Intelligent
  Intrusion Detection Systems.* ICISSP 2025, pp. 289–298. arXiv:2412.14021. **abstract.** The
  choice of flow exporter on the same captures significantly changes model performance.
- *Temporal Analysis of NetFlow Datasets for Network Intrusion Detection Systems.*
  arXiv:2503.04404. **abstract.** Describes the NF-v3 datasets and their added temporal features.
  Authors to be recorded from the full text.

**Position.** Cross-dataset loss is established. Extractor effects are established on single
datasets. A design that varies network and extractor independently on the same captures has not
been found so far; the Phase 1 search must confirm this before C1 is framed as new.

## Calibration and abstention (C2)

- A. Niculescu-Mizil, R. Caruana. *Predicting Good Probabilities with Supervised Learning.* ICML
  2005, pp. 625–632. doi:10.1145/1102351.1102430. **abstract.** Calibration of common learners;
  Platt scaling and isotonic regression.
- B. A. Alahmadi, L. Axon, I. Martinovic. *99% False Positives: A Qualitative Study of SOC
  Analysts' Perspectives on Security Alarms.* USENIX Security 2022, pp. 2783–2800. **abstract.**
  Interviews with 21 practitioners from seven SOCs on alarm quality. Grounds the alert-budget
  framing.

**Open.** Prior work on calibrated or selective classification specifically for flow-based NIDS
has not yet been searched. This is the first Phase 1 literature task for C2.

## Efficient detection (C3)

- Y. Mirsky, T. Doitshman, Y. Elovici, A. Shabtai. *Kitsune: An Ensemble of Autoencoders for
  Online Network Intrusion Detection.* NDSS 2018. arXiv:1802.09089. **abstract.** Online
  packet-level anomaly detection on a Raspberry Pi; throughput figures to be taken from the full
  paper, not the slides.

## Reference systems

To be reviewed in Phase 1 from official documentation: Zeek (connection logs and timeouts),
Suricata (flow and alert events, EVE JSON), Snort 3, Wazuh and Security Onion (alert management).
