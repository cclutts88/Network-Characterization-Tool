"""Local Unix-socket transport. The application never receives the Docker socket."""
from __future__ import annotations

import http.client
import json
import socket


class LocalRequestError(ValueError):
    """An explicit HTTP rejection from the trusted local helper."""

    def __init__(self, message: str, status_code: int):
        super().__init__(message)
        self.status_code = status_code


class LocalConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 30):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def local_request(path: str, method: str, route: str, body=None, *, token="", stream=None, size=0):
    timeout = 90
    if route in ("/upload", "/archive-recovered-uploads"):
        timeout = 1800
    elif method == "POST" and route == "/verify-sign-in":
        # The synchronous reply includes health and readiness checks both
        # before login and after a checkpoint and restart. Status polls are
        # independent. Never retry a request carrying account credentials.
        timeout = 900
    connection = LocalConnection(path, timeout=timeout)
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
    # The helper answers GET from headers alone. A separate write of "{}"
    # can race its close and turn a successful status read into a broken pipe.
    payload = None if method == "GET" else json.dumps(body or {}).encode()
    if stream is not None:
        payload = stream
        headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(size)})
    try:
        connection.request(method, route, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read(2 * 1024**2 + 1)
        if len(raw) > 2 * 1024**2:
            raise ValueError("Recovery helper response exceeds its limit")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("Recovery helper returned an invalid response")
        if response.status >= 400:
            raise LocalRequestError(result.get("detail", "Recovery helper refused this action"), response.status)
        return result
    finally:
        connection.close()
