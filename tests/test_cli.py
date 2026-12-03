
import subprocess
import sys

from logonguard import cli
from logonguard.api_client import APIError


def run_cli(*arguments):
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "logonguard.cli",
            *map(str, arguments),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )


def test_cli_normal_input(tmp_path):
    result = run_cli(
        "samples/failed_logons.jsonl",
        "--output-dir", tmp_path,
    )

    assert result.returncode == 0
    assert (tmp_path / "failed_logons.json").exists()
    assert (tmp_path / "failed_logons.csv").exists()


def test_cli_strict_mode(tmp_path):
    result = run_cli(
        "samples/malformed_logons.jsonl",
        "--strict",
        "--output-dir", tmp_path,
    )

    assert result.returncode == 2
    assert "Strict mode" in result.stderr

    assert not (tmp_path / "failed_logons.json").exists()
    assert not (tmp_path / "failed_logons.csv").exists()


def test_cli_empty_input(tmp_path):
    result = run_cli(
        "samples/empty.jsonl",
        "--output-dir", tmp_path,
    )

    assert result.returncode == 0
    assert "Total records: 0" in result.stdout


def test_cli_missing_input(tmp_path):
    result = run_cli(
        tmp_path / "missing.jsonl"
    )

    assert result.returncode == 1
    assert "not found" in result.stderr


def test_cli_source_overwrite_protection(tmp_path):
    source = tmp_path / "failed_logons.json"

    source.write_text(
        '{"timestamp":"2026-12-03T09:00:00Z",'
        '"event_id":4625,"account":"admin",'
        '"source_ip":"192.168.56.105"}\n',
        encoding="utf-8",
    )

    before = source.read_bytes()

    result = run_cli(
        source,
        "--format", "json",
        "--output-dir", tmp_path,
    )

    assert result.returncode == 1
    assert "overwrite source data" in result.stderr
    assert source.read_bytes() == before


def test_cli_json_only(tmp_path):
    result = run_cli(
        "samples/failed_logons.jsonl",
        "--format", "json",
        "--output-dir", tmp_path,
    )

    assert result.returncode == 0
    assert (tmp_path / "failed_logons.json").exists()
    assert not (tmp_path / "failed_logons.csv").exists()


def test_cli_csv_only(tmp_path):
    result = run_cli(
        "samples/failed_logons.jsonl",
        "--format", "csv",
        "--output-dir", tmp_path,
    )

    assert result.returncode == 0
    assert (tmp_path / "failed_logons.csv").exists()
    assert not (tmp_path / "failed_logons.json").exists()


def test_cli_api_failure(
    tmp_path, monkeypatch, capsys
):
    def failing_api(mode):
        raise APIError("Simulated API failure")

    monkeypatch.setattr(
        cli, "fetch_reputation", failing_api
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "logonguard.cli",
            "samples/failed_logons.jsonl",
            "--enrich",
            "--output-dir",
            str(tmp_path),
        ],
    )

    assert cli.main() == 3

    captured = capsys.readouterr()

    assert "API enrichment failed" in captured.err
    assert not (tmp_path / "failed_logons.json").exists()
    assert not (tmp_path / "failed_logons.csv").exists()


def test_unknown_ip_enrichment(monkeypatch):
    monkeypatch.setattr(
        cli,
        "fetch_reputation",
        lambda mode: [
            {
                "source_ip": "192.168.56.105",
                "risk": "high",
            }
        ],
    )

    result = cli.parse_log_file(
        "samples/unknown_source.jsonl"
    )

    result = cli.enrich_results(result, "normal")

    risks = {
        group["source_ip"]: group["risk"]
        for group in result["groups"]
    }

    assert risks["192.168.56.105"] == "high"
    assert risks["192.168.56.199"] == "unknown"

    assert result["api_enrichment"]["matched_groups"] == 1
    assert result["api_enrichment"]["unmatched_groups"] == 1
