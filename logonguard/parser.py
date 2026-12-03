
import json
import ipaddress
from pathlib import Path
from collections import Counter
from datetime import datetime


def validate_record(record):
    if not isinstance(record, dict):
        return False, "Record must be a JSON object"

    required_fields = [
        "timestamp",
        "event_id",
        "account",
        "source_ip",
    ]

    for field in required_fields:
        if field not in record:
            return False, f"Missing required field: {field}"

    if type(record["event_id"]) is not int:
        return False, "Event ID must be an integer"

    account = record["account"]

    if not isinstance(account, str) or not account.strip():
        return False, "Invalid or empty account"

    source_ip = record["source_ip"]

    if not isinstance(source_ip, str):
        return False, "Source IP must be a string"

    try:
        ipaddress.ip_address(source_ip)
    except ValueError:
        return False, "Invalid source IP address"

    try:
        timestamp = datetime.fromisoformat(
            record["timestamp"]
        )

        if timestamp.tzinfo is None:
            return False, "Timestamp must include a timezone"

    except (ValueError, TypeError):
        return False, "Invalid timestamp"

    return True, None


def parse_log_file(file_path):
    file_path = Path(file_path)

    grouped_logons = Counter()
    errors = []

    total_records = 0
    failed_logons = 0
    ignored_events = 0
    malformed_records = 0

    with file_path.open("r", encoding="utf-8-sig") as log_file:
        for line_number, line in enumerate(log_file, start=1):

            line = line.strip()

            if not line:
                continue

            total_records += 1

            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                malformed_records += 1

                errors.append({
                    "line": line_number,
                    "reason": "Invalid JSON",
                })

                continue

            valid, reason = validate_record(record)

            if not valid:
                malformed_records += 1

                errors.append({
                    "line": line_number,
                    "reason": reason,
                })

                continue

            if record["event_id"] != 4625:
                ignored_events += 1
                continue

            failed_logons += 1

            account = record["account"].strip().casefold()
            source_ip = str(
                ipaddress.ip_address(record["source_ip"])
            )

            grouped_logons[(account, source_ip)] += 1

    results = [
        {
            "account": account,
            "source_ip": source_ip,
            "failed_attempts": count,
        }
        for (account, source_ip), count
        in grouped_logons.items()
    ]

    results.sort(
        key=lambda item: (
            -item["failed_attempts"],
            item["account"],
            item["source_ip"],
        )
    )

    return {
        "summary": {
            "total_records": total_records,
            "failed_logons": failed_logons,
            "ignored_events": ignored_events,
            "malformed_records": malformed_records,
            "unique_groups": len(results),
        },
        "groups": results,
        "errors": errors,
    }


if __name__ == "__main__":
    import sys

    file_path = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else Path("samples/failed_logons.jsonl")
    )

    try:
        result = parse_log_file(file_path)
        print(json.dumps(result, indent=4))

    except FileNotFoundError:
        print("ERROR: Input file not found.", file=sys.stderr)
        sys.exit(1)

    except UnicodeError:
        print("ERROR: Invalid file encoding.", file=sys.stderr)
        sys.exit(1)

    except OSError:
        print("ERROR: Unable to read input file.", file=sys.stderr)
        sys.exit(1)
