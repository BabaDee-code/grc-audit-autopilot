"""Minimal REST client shared by the SaaS collectors.

Handles bearer/basic auth headers, timeouts, retry on HTTP 429/5xx and the three
pagination styles the supported APIs use: RFC 5988 Link headers (GitHub, GitLab,
Okta), ``@odata.nextLink`` (Microsoft Graph) and cursor fields in the body.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import Any

import requests

DEFAULT_TIMEOUT = 30
MAX_RETRIES = 4
MAX_PAGES = 500


class RestClient:
    def __init__(
        self,
        base_url: str,
        headers: dict[str, str] | None = None,
        auth: Any = None,
        session: requests.Session | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        verify: bool | str = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": "grc-audit-autopilot", "Accept": "application/json"})
        if headers:
            self.session.headers.update(headers)
        if auth is not None:
            self.session.auth = auth
        self.timeout = timeout
        self.verify = verify

    def url(self, path: str) -> str:
        return path if path.startswith("http") else f"{self.base_url}/{path.lstrip('/')}"

    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("verify", self.verify)
        for attempt in range(MAX_RETRIES + 1):
            resp = self.session.request(method, self.url(path), **kwargs)
            if resp.status_code == 429 or resp.status_code >= 500:
                if attempt == MAX_RETRIES:
                    break
                retry_after = resp.headers.get("Retry-After", "")
                delay = float(retry_after) if retry_after.replace(".", "", 1).isdigit() else 2**attempt
                time.sleep(min(delay, 60))
                continue
            break
        return resp

    def get(self, path: str, params: dict[str, Any] | None = None, allow_404: bool = False) -> Any:
        resp = self.request("GET", path, params=params)
        if allow_404 and resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json() if resp.content else None

    def post(self, path: str, json: Any = None, data: Any = None) -> Any:
        resp = self.request("POST", path, json=json, data=data)
        resp.raise_for_status()
        return resp.json() if resp.content else None

    def paginate(self, path: str, params: dict[str, Any] | None = None, items_key: str | None = None) -> Iterator[Any]:
        """Follow Link headers or @odata.nextLink until exhausted."""
        url: str | None = path
        first = True
        for _ in range(MAX_PAGES):
            if url is None:
                return
            resp = self.request("GET", url, params=params if first else None)
            resp.raise_for_status()
            first = False
            body = resp.json()
            if isinstance(body, dict):
                items = body.get(items_key or "value", [])
                next_url = body.get("@odata.nextLink")
            else:
                items, next_url = body, None
            yield from items
            url = next_url or resp.links.get("next", {}).get("url")

    def paginate_cursor(self, path: str, params: dict[str, Any], items_key: str, cursor_param: str, cursor_path: list[str]) -> Iterator[Any]:
        """Follow a cursor that the API returns inside the JSON body."""
        params = dict(params)
        for _ in range(MAX_PAGES):
            body = self.get(path, params=params)
            yield from body.get(items_key, [])
            cursor: Any = body
            for key in cursor_path:
                cursor = cursor.get(key) if isinstance(cursor, dict) else None
            if not cursor:
                return
            params[cursor_param] = cursor
