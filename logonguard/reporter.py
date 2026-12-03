
import csv
import json
from pathlib import Path


def export_json(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open(
        "w", encoding="utf-8", newline="\n"
    ) as file:
        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False,
        )
        file.write("\n")

    return output_path


def safe_csv_value(value):
    if isinstance(value, str) and (
        value.lstrip().startswith(("=", "+", "-", "@"))
        or value.startswith(("\t", "\r", "\n"))
    ):
        return "'" + value

    return value


def export_csv(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "account",
        "source_ip",
        "failed_attempts",
    ]

    if "api_enrichment" in result:
        fieldnames.append("risk")

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
            lineterminator="\n",
        )

        writer.writeheader()

        for group in result["groups"]:
            writer.writerow({
                field: safe_csv_value(group.get(field, ""))
                for field in fieldnames
            })

    return output_path
