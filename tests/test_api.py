
import secrets
import threading

import pytest

from logonguard import api_client
from mock_api import server


@pytest.fixture
def local_api(monkeypatch):
    token = secrets.token_hex(24)

    monkeypatch.setenv(
        "LOGONGUARD_API_TOKEN", token
    )

    monkeypatch.setattr(
        server, "API_TOKEN", token
    )

    monkeypatch.setattr(
        api_client, "TIMEOUT", 1
    )

    monkeypatch.setattr(
        api_client, "sleep",
        lambda seconds: None
    )

    server.REQUEST_COUNTS.clear()

    http_server = server.ThreadingHTTPServer(
        ("127.0.0.1", 0),
        server.MockAPIHandler,
    )

    port = http_server.server_address[1]

    monkeypatch.setattr(
        api_client,
        "API_URL",
        f"http://127.0.0.1:{port}/api/reputation",
    )

    thread = threading.Thread(
        target=http_server.serve_forever,
        daemon=True,
    )

    thread.start()

    try:
        yield token

    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=5)
        server.REQUEST_COUNTS.clear()


def test_normal_api_pagination(local_api):
    records = api_client.fetch_reputation("normal")

    assert len(records) == 5
    assert len(server.REQUEST_COUNTS) == 3
    assert sum(server.REQUEST_COUNTS.values()) == 3


def test_temporary_api_failure(local_api):
    records = api_client.fetch_reputation("temporary")

    assert len(records) == 5
    assert sum(server.REQUEST_COUNTS.values()) == 9


def test_permanent_api_failure(local_api):
    with pytest.raises(
        api_client.APIError,
        match="retry limit reached",
    ):
        api_client.fetch_reputation("permanent")

    assert sum(server.REQUEST_COUNTS.values()) == 3


def test_api_timeout(local_api, monkeypatch):
    import requests

    attempts = []

    def simulate_timeout(*args, **kwargs):
        attempts.append(kwargs["timeout"])

        raise requests.Timeout()

    monkeypatch.setattr(
        requests.Session,
        "get",
        simulate_timeout,
    )

    with pytest.raises(
        api_client.APIError,
        match="Request timed out",
    ):
        api_client.fetch_reputation("normal")

    assert len(attempts) == 3
    assert attempts == [1, 1, 1]


def test_invalid_credentials(local_api, monkeypatch):
    monkeypatch.setenv(
        "LOGONGUARD_API_TOKEN",
        secrets.token_hex(24),
    )

    with pytest.raises(
        api_client.APIError,
        match="HTTP 401",
    ):
        api_client.fetch_reputation("normal")


def test_missing_credentials(monkeypatch):
    monkeypatch.delenv(
        "LOGONGUARD_API_TOKEN",
        raising=False,
    )

    with pytest.raises(
        api_client.APIError,
        match="not configured",
    ):
        api_client.fetch_reputation("normal")


def test_credentials_not_logged(local_api, capsys):
    api_client.fetch_reputation("normal")

    captured = capsys.readouterr()

    assert local_api not in captured.out
    assert local_api not in captured.err


def test_pagination_loop(local_api, monkeypatch):
    def repeated_page(session, params):
        return {
            "items": [],
            "next_page": 1,
        }

    monkeypatch.setattr(
        api_client,
        "request_page",
        repeated_page,
    )

    with pytest.raises(
        api_client.APIError,
        match="Pagination loop detected",
    ):
        api_client.fetch_reputation()


def test_maximum_page_limit(local_api, monkeypatch):
    def endless_pages(session, params):
        return {
            "items": [],
            "next_page": params["page"] + 1,
        }

    monkeypatch.setattr(
        api_client,
        "request_page",
        endless_pages,
    )

    with pytest.raises(
        api_client.APIError,
        match="Maximum page limit reached",
    ):
        api_client.fetch_reputation()


def test_invalid_api_response(local_api, monkeypatch):
    monkeypatch.setattr(
        api_client,
        "request_page",
        lambda session, params: [],
    )

    with pytest.raises(
        api_client.APIError,
        match="Invalid API response structure",
    ):
        api_client.fetch_reputation()


@pytest.mark.parametrize(
    "invalid_risk",
    [[], {}, None, 123],
)
def test_invalid_risk_type(
    local_api, monkeypatch, invalid_risk
):
    monkeypatch.setattr(
        api_client,
        "request_page",
        lambda session, params: {
            "items": [
                {
                    "source_ip": "192.168.56.105",
                    "risk": invalid_risk,
                }
            ],
            "next_page": None,
        },
    )

    with pytest.raises(
        api_client.APIError,
        match="Invalid reputation record",
    ):
        api_client.fetch_reputation()
