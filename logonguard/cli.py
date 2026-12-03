
import argparse
import sys
from pathlib import Path

from logonguard.parser import parse_log_file
from logonguard.reporter import export_json, export_csv


def main():
    parser = argparse.ArgumentParser(
        description="LogonGuard CLI - Failed Logon Analysis Utility"
    )

    parser.add_argument(
        "input",
        type=Path,
        help="Path to the input JSONL log file",
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directory for generated reports",
    )

    parser.add_argument(
        "--format",
        choices=["json", "csv", "both"],
        default="both",
        help="Report output format",
    )

    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if malformed records are detected",
    )

    args = parser.parse_args()

    try:
        result = parse_log_file(args.input)

        summary = result["summary"]

        print("LogonGuard CLI")
        print("-" * 40)
        print(f"Input: {args.input}")
        print(f"Total records: {summary['total_records']}")
        print(f"Failed logons: {summary['failed_logons']}")
        print(f"Ignored events: {summary['ignored_events']}")
        print(f"Malformed records: {summary['malformed_records']}")
        print(f"Unique groups: {summary['unique_groups']}")

        if summary["malformed_records"] > 0:
            print(
                "WARNING: Malformed records were detected.",
                file=sys.stderr,
            )

        if args.strict and summary["malformed_records"] > 0:
            print(
                "ERROR: Strict mode rejected malformed input.",
                file=sys.stderr,
            )
            return 2

        output_dir = args.output_dir

        json_path = output_dir / "failed_logons.json"
        csv_path = output_dir / "failed_logons.csv"

        targets = []

        if args.format in ("json", "both"):
            targets.append(json_path)

        if args.format in ("csv", "both"):
            targets.append(csv_path)

        for target in targets:
            if (
                target.resolve() == args.input.resolve()
                or (
                    target.exists()
                    and target.samefile(args.input)
                )
            ):
                print(
                    "ERROR: Output would overwrite source data.",
                    file=sys.stderr,
                )
                return 1

        if args.format in ("json", "both"):
            export_json(result, json_path)
            print(f"JSON report: {json_path}")

        if args.format in ("csv", "both"):
            export_csv(result, csv_path)
            print(f"CSV report: {csv_path}")

        print("Analysis completed successfully.")

        return 0

    except FileNotFoundError:
        print(
            "ERROR: Required file or path not found.",
            file=sys.stderr,
        )
        return 1

    except UnicodeError:
        print(
            "ERROR: Invalid input file encoding.",
            file=sys.stderr,
        )
        return 1

    except OSError:
        print(
            "ERROR: Unable to read input or write reports.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
