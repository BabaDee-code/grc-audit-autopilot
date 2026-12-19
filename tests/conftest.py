import json
from datetime import datetime, timezone

import pytest
import requests

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)


@pytest.fixture
def now():
    return NOW


def make_response(url, payload, status=200, headers=None):
    resp = requests.Response()
    resp.status_code = status
    resp.url = url
    resp._content = json.dumps(payload).encode() if payload is not None else b""
    resp.headers.update(headers or {})
    return resp


class FakeSession(requests.Session):
    """A requests.Session that answers from a {url_substring: payload} table, so live code paths run offline."""

    def __init__(self, routes):
        super().__init__()
        self.routes = routes
        self.calls = []

    def request(self, method, url, params=None, **kwargs):
        self.calls.append((method, url, params))
        for key in sorted(self.routes, key=len, reverse=True):
            if key in url:
                value = self.routes[key]
                if isinstance(value, tuple):
                    status, payload, headers = (value + ({},))[:3]
                    return make_response(url, payload, status, headers)
                return make_response(url, value)
        return make_response(url, {"message": "not found"}, 404)
