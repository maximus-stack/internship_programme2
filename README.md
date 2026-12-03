
# LogonGuard CLI

## Overview

LogonGuard CLI is a Python-based command-line security
utility designed to analyse failed authentication events.

The project is developed as part of Week 3 of a
12-week cybersecurity internship programme.

## Objectives

- Parse synthetic Windows failed logon records.
- Group failed authentication attempts by account and source.
- Handle malformed and empty input safely.
- Generate structured JSON and CSV reports.
- Integrate with a local mock API.
- Implement timeouts, pagination and bounded retries.
- Protect credentials from exposure in source code and logs.
- Validate application behaviour using automated tests.

## Technology Stack

- Python
- Git
- JSON and CSV
- Requests
- Pytest
- Visual Studio Code

## Development Environment

Windows with a dedicated Python virtual environment.

## Dependency Installation

Create a virtual environment:

    python -m venv .venv

Activate the virtual environment in PowerShell:

    .\.venv\Scripts\Activate.ps1

Install project dependencies:

    python -m pip install -r requirements.txt

## Security Considerations

- Only synthetic security records are used.
- Source log files must not be modified.
- Credentials must not be hardcoded.
- Generated reports are excluded from version control.
- API requests must use bounded timeouts and retries.

## Project Status

Under development.
