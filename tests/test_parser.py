
import json
import pytest

from logonguard.parser import parse_log_file, validate_record


def test_normal_input():
    result = parse_log_file("samples/failed_logons.jsonl")

    assert result["summary"] == {
        "total_records": 10,
        "failed_logons": 9,
        "ignored_events": 1,
        "malformed_records": 0,
        "unique_groups": 5,
    }


def test_grouping_by_account_and_source():
    result = parse_log_file("samples/failed_logons.jsonl")

    groups = {
        (group["account"], group["source_ip"]):
        group["failed_attempts"]
        for group in result["groups"]
    }

    assert groups[("administrator", "192.168.56.105")] == 3
    assert groups[("administrator", "192.168.56.110")] == 1
    assert groups[("mjones", "192.168.56.105")] == 2
    assert len(groups) == 5


def test_malformed_input():
    result = parse_log_file(
        "samples/malformed_logons.jsonl"
    )

    assert result["summary"]["total_records"] == 8
    assert result["summary"]["failed_logons"] == 3
    assert result["summary"]["malformed_records"] == 4
    assert len(result["errors"]) == 4


def test_empty_input():
    result = parse_log_file("samples/empty.jsonl")

    assert result["summary"]["total_records"] == 0
    assert result["summary"]["failed_logons"] == 0
    assert result["groups"] == []
    assert result["errors"] == []


def test_missing_input(tmp_path):
    with pytest.raises(FileNotFoundError):
        parse_log_file(tmp_path / "missing.jsonl")


def test_source_data_preserved(tmp_path):
    source = tmp_path / "input.jsonl"

    source.write_text(
        '{"timestamp":"2026-12-03T09:00:00Z",'
        '"event_id":4625,"account":"admin",'
        '"source_ip":"192.168.56.105"}\n',
        encoding="utf-8",
    )

    before = source.read_bytes()

    parse_log_file(source)

    assert source.read_bytes() == before


def test_repeatable_results():
    first = parse_log_file("samples/failed_logons.jsonl")
    second = parse_log_file("samples/failed_logons.jsonl")

    assert first == second


def test_account_normalisation(tmp_path):
    source = tmp_path / "accounts.jsonl"

    records = [
        {
            "timestamp": "2026-12-03T09:00:00Z",
            "event_id": 4625,
            "account": account,
            "source_ip": "192.168.56.105",
        }
        for account in ["Admin", "ADMIN", "admin"]
    ]

    source.write_text(
        "\n".join(json.dumps(record) for record in records),
        encoding="utf-8",
    )

    result = parse_log_file(source)

    assert result["summary"]["unique_groups"] == 1
    assert result["groups"][0]["failed_attempts"] == 3


@pytest.mark.parametrize(
    "field,value",
    [
        ("account", ""),
        ("account", None),
        ("source_ip", "invalid-ip"),
        ("source_ip", 123),
        ("event_id", "4625"),
        ("event_id", True),
        ("timestamp", "invalid-date"),
        ("timestamp", "2026-12-03T09:00:00"),
    ],
)
def test_invalid_record_fields(field, value):
    record = {
        "timestamp": "2026-12-03T09:00:00Z",
        "event_id": 4625,
        "account": "admin",
        "source_ip": "192.168.56.105",
    }

    record[field] = value

    valid, reason = validate_record(record)

    assert valid is False
    assert reason is not None


def test_invalid_json_object():
    valid, reason = validate_record(["not", "an", "object"])

    assert valid is False
    assert reason is not None


def test_invalid_file_encoding(tmp_path):
    source = tmp_path / "invalid.jsonl"
    source.write_bytes(b"\xff\xfe\xff")

    with pytest.raises(UnicodeError):
        parse_log_file(source)


def test_excessive_json_nesting(tmp_path):
    source = tmp_path / "nested.jsonl"

    malformed = "[" * 10000 + "]" * 10000

    valid = json.dumps({
        "timestamp": "2026-12-03T09:00:00Z",
        "event_id": 4625,
        "account": "admin",
        "source_ip": "192.168.56.105",
    })

    source.write_text(
        malformed + "\n" + valid + "\n",
        encoding="utf-8",
    )

    result = parse_log_file(source)

    assert result["summary"]["total_records"] == 2
    assert result["summary"]["malformed_records"] == 1
    assert result["summary"]["failed_logons"] == 1
