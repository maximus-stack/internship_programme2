
import argparse
import json
import os
import sys
from time import sleep
import uuid

import requests


API_URL = "http://127.0.0.1:8000/api/reputation"

TIMEOUT = 1
MAX_ATTEMPTS = 3
MAX_PAGES = 20
PAGE_SIZE = 2

RETRYABLE_STATUS_CODES = {
    429, 500, 502, 503, 504
}


class APIError(Exception):
    pass


def request_page(session, params):

    for attempt in range(1, MAX_ATTEMPTS + 1):

        print(
            f"API page {params['page']}: "
            f"attempt {attempt}/{MAX_ATTEMPTS}",
            file=sys.stderr,
        )

        try:
            response = session.get(
                API_URL,
                params=params,
                timeout=TIMEOUT,
                allow_redirects=False,
            )

        except requests.Timeout:
            reason = "Request timed out"

        except requests.ConnectionError:
            reason = "Connection failed"

        except requests.RequestException:
            raise APIError("API request failed") from None

        else:

            if response.status_code == 200:

                try:
                    data = response.json()

                except ValueError:
                    raise APIError(
                        "Invalid API JSON response"
                    ) from None

                return data

            if response.status_code in RETRYABLE_STATUS_CODES:
                reason = f"HTTP {response.status_code}"

            else:
                raise APIError(
                    f"API returned HTTP {response.status_code}"
                )

        if attempt == MAX_ATTEMPTS:
            raise APIError(
                f"{reason}; retry limit reached "
                f"({MAX_ATTEMPTS} attempts)"
            )

        print(
            f"WARNING: {reason}. Retrying.",
            file=sys.stderr,
        )

        sleep(0.5 * (2 ** (attempt - 1)))


def fetch_reputation(mode="normal"):

    token = os.environ.get("LOGONGUARD_API_TOKEN")

    if not token:
        raise APIError(
            "LOGONGUARD_API_TOKEN is not configured"
        )

    records = []
    page = 1
    visited_pages = set()
    run_id = uuid.uuid4().hex

    with requests.Session() as session:

        session.trust_env = False

        session.headers.update({
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        })

        for _ in range(MAX_PAGES):

            if page in visited_pages:
                raise APIError("Pagination loop detected")

            visited_pages.add(page)

            data = request_page(
                session,
                {
                    "page": page,
                    "limit": PAGE_SIZE,
                    "mode": mode,
                    "run_id": run_id,
                },
            )

            if not isinstance(data, dict):
                raise APIError("Invalid API response structure")

            items = data.get("items")

            if not isinstance(items, list):
                raise APIError("Invalid API items")

            for item in items:
                if (
                    not isinstance(item, dict)
                    or not isinstance(item.get("source_ip"), str)
                    or not isinstance(item.get("risk"), str)
                    or item.get("risk") not in {
                        "low", "medium", "high"
                    }
                ):
                    raise APIError("Invalid reputation record")

                records.append(item)

            if "next_page" not in data:
                raise APIError("Missing pagination information")

            next_page = data["next_page"]

            if next_page is None:
                return records

            if type(next_page) is not int or next_page < 1:
                raise APIError("Invalid next page")

            page = next_page

    raise APIError("Maximum page limit reached")


def main():

    parser = argparse.ArgumentParser(
        description="LogonGuard Mock API Client"
    )

    parser.add_argument(
        "--mode",
        choices=[
            "normal",
            "temporary",
            "permanent",
            "timeout",
        ],
        default="normal",
    )

    args = parser.parse_args()

    try:
        records = fetch_reputation(args.mode)

        print(json.dumps(
            {
                "total_records": len(records),
                "records": records,
            },
            indent=4,
        ))

        return 0

    except APIError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
