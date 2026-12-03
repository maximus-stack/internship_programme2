
import csv
import json

from logonguard.parser import parse_log_file
from logonguard.reporter import (
    export_json,
    export_csv,
    safe_csv_value,
)


def test_json_export(tmp_path):
    result = parse_log_file("samples/failed_logons.jsonl")

    destination = tmp_path / "report.json"

    export_json(result, destination)

    assert destination.exists()

    actual = json.loads(
        destination.read_text(encoding="utf-8")
    )

    assert actual == result


def test_csv_export(tmp_path):
    result = parse_log_file("samples/failed_logons.jsonl")

    destination = tmp_path / "report.csv"

    export_csv(result, destination)

    with destination.open(
        encoding="utf-8", newline=""
    ) as file:

        rows = list(csv.DictReader(file))

    assert len(rows) == 5

    assert sum(
        int(row["failed_attempts"])
        for row in rows
    ) == 9


def test_empty_csv_export(tmp_path):
    result = parse_log_file("samples/empty.jsonl")

    destination = tmp_path / "empty.csv"

    export_csv(result, destination)

    assert destination.read_text(
        encoding="utf-8"
    ).strip() == "account,source_ip,failed_attempts"


def test_json_repeatability(tmp_path):
    result = parse_log_file("samples/failed_logons.jsonl")

    first = tmp_path / "first.json"
    second = tmp_path / "second.json"

    export_json(result, first)
    export_json(result, second)

    assert first.read_bytes() == second.read_bytes()


def test_csv_repeatability(tmp_path):
    result = parse_log_file("samples/failed_logons.jsonl")

    first = tmp_path / "first.csv"
    second = tmp_path / "second.csv"

    export_csv(result, first)
    export_csv(result, second)

    assert first.read_bytes() == second.read_bytes()


def test_csv_formula_protection():
    dangerous_values = [
        "=1+1",
        "+1+1",
        "-1+1",
        "@SUM(A1:A2)",
        "  =1+1",
        "\t=1+1",
    ]

    for value in dangerous_values:
        assert safe_csv_value(value) == "'" + value

    assert safe_csv_value("administrator") == "administrator"


def test_enriched_csv(tmp_path):
    result = {
        "groups": [
            {
                "account": "administrator",
                "source_ip": "192.168.56.105",
                "failed_attempts": 3,
                "risk": "high",
            }
        ],
        "api_enrichment": {
            "status": "success"
        },
    }

    destination = tmp_path / "enriched.csv"

    export_csv(result, destination)

    with destination.open(
        encoding="utf-8", newline=""
    ) as file:

        rows = list(csv.DictReader(file))

    assert rows[0]["risk"] == "high"
    assert rows[0]["failed_attempts"] == "3"


def test_output_directory_creation(tmp_path):
    result = parse_log_file("samples/empty.jsonl")

    destination = tmp_path / "nested" / "report.json"

    export_json(result, destination)

    assert destination.exists()
