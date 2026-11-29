"""Command-line entry point: `sentinelai <command>`."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request
from collections.abc import Sequence
from pathlib import Path

import pandas as pd

from sentinelai import export, manifest, splits, store
from sentinelai.datasets import cicids2018

LOAD_REPORTS = "load_reports.json"


def _fetch(args: argparse.Namespace) -> int:
    m = manifest.load_manifest(args.manifest)
    if not m.download:
        print("error: manifest has no download base URL", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    for entry in m.files:
        target = args.out / entry.path
        if manifest.verify_file(entry, args.out).status is manifest.Status.OK:
            print(f"present  {entry.path}")
            continue
        url = m.download + urllib.parse.quote(str(entry.path))
        if not url.startswith("https://"):
            print(f"error: refusing non-HTTPS download {url}", file=sys.stderr)
            return 2
        print(f"fetching {entry.path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_suffix(target.suffix + ".part")
        with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as out:  # noqa: S310
            while chunk := response.read(1 << 20):
                out.write(chunk)
        partial.replace(target)
    results = manifest.verify(m, args.out)
    for r in results:
        print(f"{r.status.value:<14} {r.entry.path}")
    return 0 if all(r.status is manifest.Status.OK for r in results) else 1


def _prepare(args: argparse.Namespace) -> int:
    args.out.mkdir(parents=True, exist_ok=True)
    reports = []
    for path in sorted(args.raw.glob("*.csv")):
        frame, report = cicids2018.load(path)
        frame.to_parquet(args.out / f"{path.stem}.parquet", index=False)
        reports.append(report.as_dict())
        print(json.dumps(report.as_dict()))
    (args.out / LOAD_REPORTS).write_text(json.dumps(reports, indent=2), encoding="utf-8")
    return 0


def _load_processed(directory: Path) -> pd.DataFrame:
    parts = sorted(directory.glob("*.parquet"))
    if not parts:
        raise FileNotFoundError(f"no parquet files in {directory}")
    return pd.concat([pd.read_parquet(p) for p in parts], ignore_index=True)


def _dataset_info(processed: Path, manifest_path: Path | None) -> dict[str, object]:
    info: dict[str, object] = {"name": cicids2018.DATASET, "processed": processed.name}
    reports = processed / LOAD_REPORTS
    if reports.is_file():
        info["load_reports"] = json.loads(reports.read_text(encoding="utf-8"))
    if manifest_path is not None:
        m = manifest.load_manifest(manifest_path)
        info["manifest"] = {
            "source": m.source,
            "retrieved": m.retrieved.isoformat(),
            "files": {str(f.path): f.sha256 for f in m.files},
        }
    return info


def _train(args: argparse.Namespace) -> int:
    from sentinelai import training

    frame = _load_processed(args.processed)
    config = training.TrainConfig(
        split=splits.SplitConfig(holdout_date=args.holdout_date),
        include_random_forest=not args.no_random_forest,
        exclude_features=tuple(args.exclude_feature),
    )
    record = training.train(
        frame, args.bundle, config, _dataset_info(args.processed, args.manifest)
    )
    record["kind"] = args.kind
    args.record.parent.mkdir(parents=True, exist_ok=True)
    args.record.write_text(json.dumps(record, indent=2), encoding="utf-8")
    detector = record["models"][record["detector"]]["test"]["at_threshold"]
    print(
        json.dumps(
            {
                "model_version": record["model_version"],
                "record": str(args.record),
                "test_recall": detector["recall"],
                "test_false_positive_rate": detector["false_positive_rate"],
            }
        )
    )
    return 0


def _ingest(args: argparse.Namespace) -> int:
    from sentinelai import pipeline
    from sentinelai.model import Bundle

    bundle = Bundle.load(args.bundle)
    conn = store.connect(args.db)
    if args.csv is not None:
        frame, report = cicids2018.load(args.csv)
        source, load_report = args.csv.name, report.as_dict()
    else:
        full = _load_processed(args.processed)
        cfg = bundle.manifest.get("dataset", {}).get("split")
        config = splits.SplitConfig(**cfg) if cfg else splits.SplitConfig()
        frame = full[splits.assign(full, config) == args.partition].reset_index(drop=True)
        source, load_report = f"{args.processed.name}:{args.partition}", None
    run = pipeline.ingest(conn, frame, bundle, source, cicids2018.DATASET, load_report)
    print(json.dumps(run))
    return 0


def _import_experiment(args: argparse.Namespace) -> int:
    from sentinelai import experiments

    record = json.loads(args.record.read_text(encoding="utf-8"))
    experiments.validate(record)
    store.save_experiment(store.connect(args.db), record)
    print(record["experiment_id"])
    return 0


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from sentinelai.api import create_app

    app = create_app(args.db, args.bundle, args.static, allow_uploads=args.allow_uploads)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def _export(args: argparse.Namespace) -> int:
    export.export_static(args.db, args.bundle, args.out, max_flows=args.max_flows)
    print(f"wrote {args.out}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinelai")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("fetch", help="download and verify the files listed in a manifest")
    p.add_argument("manifest", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=_fetch)

    p = sub.add_parser("prepare", help="clean CSE-CIC-IDS2018 CSV files into parquet")
    p.add_argument("--raw", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=_prepare)

    p = sub.add_parser("train", help="train baselines and write a model bundle")
    p.add_argument("--processed", type=Path, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--record", type=Path, required=True)
    p.add_argument("--manifest", type=Path)
    p.add_argument("--no-random-forest", action="store_true")
    p.add_argument("--holdout-date", help="use every flow of this day (YYYY-MM-DD) as test data")
    p.add_argument("--exclude-feature", action="append", default=[], metavar="NAME")
    p.add_argument("--kind", default="baseline", help="experiment kind recorded in the record")
    p.set_defaults(func=_train)

    p = sub.add_parser("ingest", help="score flows and store events")
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--db", type=Path, required=True)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", type=Path)
    src.add_argument("--processed", type=Path)
    p.add_argument("--partition", choices=[splits.TEST, splits.VALIDATION], default=splits.TEST)
    p.set_defaults(func=_ingest)

    p = sub.add_parser("import-experiment", help="validate and store an experiment record")
    p.add_argument("record", type=Path)
    p.add_argument("--db", type=Path, required=True)
    p.set_defaults(func=_import_experiment)

    p = sub.add_parser("serve", help="run the API and console")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--bundle", type=Path)
    p.add_argument("--static", type=Path, default=Path("frontend/dist"))
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--allow-uploads", action="store_true")
    p.set_defaults(func=_serve)

    p = sub.add_parser("export-static", help="write JSON for the static console build")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--bundle", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--max-flows", type=int, default=5000)
    p.set_defaults(func=_export)

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
