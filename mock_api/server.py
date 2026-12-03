
import json
import os
import time
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from threading import Lock


HOST = "127.0.0.1"
PORT = 8000

API_TOKEN = os.environ.get("LOGONGUARD_API_TOKEN")

RECORDS = [
    {"source_ip": "192.168.56.105", "risk": "high"},
    {"source_ip": "192.168.56.110", "risk": "medium"},
    {"source_ip": "192.168.56.120", "risk": "low"},
    {"source_ip": "192.168.56.130", "risk": "medium"},
    {"source_ip": "192.168.56.140", "risk": "high"},
]

REQUEST_COUNTS = {}
REQUEST_LOCK = Lock()


class MockAPIHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def send_json(self, status, data):
        body = json.dumps(data).encode("utf-8")

        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):

        parsed_url = urlparse(self.path)

        if parsed_url.path != "/api/reputation":
            self.send_json(404, {"error": "Not found"})
            return

        authorization = self.headers.get("Authorization", "")

        if not hmac.compare_digest(
            authorization.encode("utf-8"),
            f"Bearer {API_TOKEN}".encode("utf-8"),
        ):
            print("Request rejected: authentication failed")
            self.send_json(401, {"error": "Unauthorized"})
            return

        params = parse_qs(parsed_url.query)

        try:
            page = int(params.get("page", ["1"])[0])
            limit = int(params.get("limit", ["2"])[0])

            if page < 1 or limit < 1 or limit > 100:
                raise ValueError

        except ValueError:
            self.send_json(400, {"error": "Invalid pagination"})
            return

        mode = params.get("mode", ["normal"])[0]
        run_id = params.get("run_id", ["default"])[0]

        request_key = (mode, run_id, page)

        with REQUEST_LOCK:
            REQUEST_COUNTS[request_key] = (
                REQUEST_COUNTS.get(request_key, 0) + 1
            )
            attempt = REQUEST_COUNTS[request_key]

        print(
            f"Request: mode={mode}, "
            f"page={page}, attempt={attempt}"
        )

        if mode == "timeout":
            time.sleep(3)

        if mode == "temporary" and attempt <= 2:
            self.send_json(
                503,
                {"error": "Temporary service failure"},
            )
            return

        if mode == "permanent":
            self.send_json(
                503,
                {"error": "Service unavailable"},
            )
            return

        start = (page - 1) * limit
        end = start + limit

        items = RECORDS[start:end]

        next_page = page + 1 if end < len(RECORDS) else None

        self.send_json(
            200,
            {
                "items": items,
                "page": page,
                "next_page": next_page,
                "total": len(RECORDS),
            },
        )


if __name__ == "__main__":

    if not API_TOKEN:
        raise SystemExit(
            "ERROR: LOGONGUARD_API_TOKEN is not configured."
        )

    server = ThreadingHTTPServer(
        (HOST, PORT),
        MockAPIHandler,
    )

    print(f"Mock API running at http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop the server.")

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        print("\nMock API stopped.")

    finally:
        server.server_close()
