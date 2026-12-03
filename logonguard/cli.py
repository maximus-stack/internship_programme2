
import argparse
import sys
from pathlib import Path

from logonguard.parser import parse_log_file
from logonguard.reporter import export_json, export_csv
from logonguard.api_client import fetch_reputation, APIError


def enrich_results(result, mode):

    records = fetch_reputation(mode)

    reputation = {
        record["source_ip"]: record["risk"]
        for record in records
    }

    matched_groups = 0
    unmatched_groups = 0

    for group in result["groups"]:

        source_ip = group["source_ip"]

        if source_ip in reputation:
            group["risk"] = reputation[source_ip]
            matched_groups += 1
        else:
            group["risk"] = "unknown"
            unmatched_groups += 1

    result["api_enrichment"] = {
        "status": "success",
        "records_retrieved": len(records),
        "matched_groups": matched_groups,
        "unmatched_groups": unmatched_groups,
    }

    return result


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

    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Enrich results using the local mock API",
    )

    parser.add_argument(
        "--api-mode",
        choices=[
            "normal",
            "temporary",
            "permanent",
            "timeout",
        ],
        default="normal",
        help="Mock API behaviour",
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

        if len(targets) == 2:
            if (
                targets[0].resolve() == targets[1].resolve()
                or (
                    targets[0].exists()
                    and targets[1].exists()
                    and targets[0].samefile(targets[1])
                )
            ):
                print(
                    "ERROR: Report destinations overlap.",
                    file=sys.stderr,
                )
                return 1

        if args.enrich:

            print("Retrieving API reputation records...")

            result = enrich_results(
                result,
                args.api_mode,
            )

            print(
                "API records retrieved: "
                f"{result['api_enrichment']['records_retrieved']}"
            )

            print(
                "Matched groups: "
                f"{result['api_enrichment']['matched_groups']}"
            )

            print(
                "Unmatched groups: "
                f"{result['api_enrichment']['unmatched_groups']}"
            )

        if args.format in ("json", "both"):
            export_json(result, json_path)
            print(f"JSON report: {json_path}")

        if args.format in ("csv", "both"):
            export_csv(result, csv_path)
            print(f"CSV report: {csv_path}")

        print("Analysis completed successfully.")

        return 0

    except APIError as error:
        print(
            f"ERROR: API enrichment failed: {error}",
            file=sys.stderr,
        )
        return 3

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
