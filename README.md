
# LogonGuard CLI

## Overview

LogonGuard CLI is a Python-based command-line security
utility developed as part of Week 3 of a 12-week
cybersecurity internship programme.

It analyses synthetic Windows failed authentication
events, groups failed logons by account and source IP,
and generates structured JSON and CSV reports.

Optional integration with a local mock API provides
synthetic IP reputation enrichment.

## Features

- Windows Event ID 4625 analysis.
- Account and source IP aggregation.
- Account name and IP address normalisation.
- Malformed record detection and reporting.
- Empty input handling.
- Strict input validation mode.
- Deterministic JSON and CSV exports.
- Source file overwrite protection.
- Basic CSV formula injection mitigation.
- Local API reputation enrichment.
- API pagination, timeouts and bounded retries.
- Environment-based API authentication.
- 50 automated test cases.

## Requirements

- Python 3.14 (tested on Python 3.14.10)
- Git
- Requests
- Pytest

Tested on Windows using PowerShell.

## Installation

From the repository root, create a virtual environment:

    python -m venv .venv

Activate it:

    .\.venv\Scripts\Activate.ps1

If activation is blocked, and local policy permits:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned

Alternatively, invoke Python directly from the
virtual environment without activating it.

Install dependencies:

    python -m pip install -r requirements.txt

## Project Structure

    logonguard/
        __init__.py
        parser.py
        reporter.py
        cli.py
        api_client.py
    mock_api/
        server.py
    samples/
        failed_logons.jsonl
        malformed_logons.jsonl
        empty.jsonl
        unknown_source.jsonl
    tests/
        test_parser.py
        test_reporter.py
        test_api.py
        test_cli.py
    README.md
    CODE_REVIEW.md
    requirements.txt
    .gitignore

Generated reports and assessment evidence are stored
separately and excluded from version control.

## Input Format

The application accepts UTF-8 JSON Lines files.

Each record must contain:

- timestamp: ISO 8601 timestamp with timezone.
- event_id: Integer Windows event identifier.
- account: Non-empty account name.
- source_ip: Valid IPv4 or IPv6 address.

Example:

    {"timestamp":"2026-12-03T09:00:00Z","event_id":4625,"account":"admin","source_ip":"192.168.56.105"}

Only valid Event ID 4625 records are aggregated.
Other valid event types are counted as ignored events.

Blank lines are ignored.

Malformed records are counted and documented using
their line numbers and validation error descriptions.

## Basic Usage

Display available command-line options:

    python -m logonguard.cli --help

Generate JSON and CSV reports:

    python -m logonguard.cli samples/failed_logons.jsonl

Specify an output directory:

    python -m logonguard.cli samples/failed_logons.jsonl --output-dir reports/normal

Generate JSON only:

    python -m logonguard.cli samples/failed_logons.jsonl --format json

Generate CSV only:

    python -m logonguard.cli samples/failed_logons.jsonl --format csv

Reject malformed input:

    python -m logonguard.cli samples/malformed_logons.jsonl --strict

## Local Mock API

The mock API listens on:

    http://127.0.0.1:8000/api/reputation

Configure LOGONGUARD_API_TOKEN with the same disposable
laboratory token in both the server and client terminals.

Avoid placing actual credentials in source code,
command history, reports or documentation.

Start the mock API in Terminal 1:

    python -m mock_api.server

In Terminal 2, run:

    python -m logonguard.api_client --mode normal

Supported API modes:

- normal: Successful API requests.
- temporary: Temporary HTTP 503 failures.
- permanent: Persistent HTTP 503 failures.
- timeout: Delayed responses.

The client implements:

- One-second request timeout.
- Maximum three attempts per page.
- Exponential retry delays.
- Two records per requested page.
- Maximum twenty pages.
- Pagination loop detection.
- API response validation.
- No automatic redirects.

Authentication failures are not retried.

## API Enrichment

Generate enriched reports:

    python -m logonguard.cli samples/failed_logons.jsonl --enrich

Simulate temporary API failures:

    python -m logonguard.cli samples/failed_logons.jsonl --enrich --api-mode temporary

Simulate permanent API failures:

    python -m logonguard.cli samples/failed_logons.jsonl --enrich --api-mode permanent

Unmatched IP addresses receive an unknown risk
classification.

All reputation classifications are synthetic.

If requested enrichment fails, no new reports
are generated.

## Generated Reports

The default output directory is reports/.

Output files:

- failed_logons.json
- failed_logons.csv

JSON contains analysis statistics, grouped failed
logons, validation errors and optional enrichment.

CSV contains grouped failed logons and optional
risk classifications.

## Exit Codes

Main command-line interface:

| Code | Meaning |
|---|---|
| 0 | Successful execution |
| 1 | Input, output or file handling failure |
| 2 | Strict mode rejection or invalid CLI arguments |
| 3 | API enrichment failure |

The standalone API client returns 0 on success
and 1 for handled API failures.

## Automated Testing

Execute the complete test suite:

    python -m pytest -v

Test categories:

| Component | Tests |
|---|---:|
| Parser | 19 |
| Report generator | 8 |
| API client | 14 |
| CLI integration | 9 |
| Total | 50 |

Generate an XML test report:

    python -m pytest --junitxml=evidence/test-results.xml

All 50 tests passed in the Windows lab environment.

## Security Considerations

- Source files are opened in read-only mode.
- Output paths are checked against source paths.
- API credentials are obtained from environment variables.
- Credentials must not be committed to Git.
- API authentication headers are not deliberately logged.
- Generated reports and evidence are excluded from Git.
- CSV formula injection mitigation is implemented.
- Only synthetic security records are included.

## Known Limitations

- Native Windows EVTX files are not supported.
- The mock API is intended for localhost laboratory use.
- The mock API does not provide real threat intelligence.
- API timeouts are not an overall execution deadline.
- Mock API request counters grow until server restart.
- Existing reports can remain after failed executions.
- CSV formula mitigation is not guaranteed across
  every spreadsheet application.
- Production-scale performance has not been assessed.

## Code Review

An AI-assisted static code review was performed.

Identified implementation issues were addressed and
five additional regression tests were introduced.

See CODE_REVIEW.md for findings and resolutions.

## Project Status

Core implementation and automated testing completed.
