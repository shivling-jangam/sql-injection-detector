"""Command line: python -m app.cli --log sample_data/access.log | --payload "1' OR 1=1--" """

import argparse
import json
from pathlib import Path

from app.analyzer import analyze_log, analyze_payload


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Detect SQL injection patterns (text analysis only).")
    parser.add_argument("--log")
    parser.add_argument("--payload")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=60)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if bool(args.log) == bool(args.payload):
        parser.error("give exactly one of --log or --payload")

    if args.payload:
        report = analyze_payload(args.payload)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"flagged={report['flagged']} severity={report['severity']}")
            for item in report["indicators"]:
                print(f"  [{item['severity']:6}] {item['id']}")
        return 0

    path = Path(args.log)
    if not path.is_file():
        print(f"File not found: {path}")
        return 1
    report = analyze_log(path.read_text(encoding="utf-8", errors="replace").splitlines(),
                         args.threshold, args.window)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    s = report["summary"]
    print(f"Requests: {s['requests']}  Flagged: {s['flagged_requests']}  IPs: {s['flagged_ips']}")
    for src in report["sources"]:
        auto = " automated?" if src["automated_scanning_suspected"] else ""
        print(f"[{src['worst_severity'].upper():6}] {src['ip']:15} {src['flagged_requests']:3} req{auto}")
    print(report["interpretation"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
