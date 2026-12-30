const DATASET_URL = "https://registry.opendata.aws/cse-cic-ids2018";

export function DatasetCitation({ className }: { className?: string }) {
  return (
    <p className={className}>
      A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018) was accessed on 29 November 2026 from{" "}
      <a href={DATASET_URL}>{DATASET_URL}</a>. I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani,
      "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,"
      ICISSP 2018.
    </p>
  );
}
