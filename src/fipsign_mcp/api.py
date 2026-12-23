"""Requests to the FIPSign API."""

from __future__ import annotations

from typing import Any, Optional

import httpx

from .config import Config

TIMEOUT_SECONDS = 30.0


class ToolError(Exception):
    """A failure the model should see as an error of the tool: the message, and what the API said."""

    def __init__(self, message: str, detail: Optional[dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}


async def send(config: Config, method: str, path: str, *, body: Any = None, auth: bool = True) -> tuple[int, dict[str, Any]]:
    """One request, whatever the API answers. ``auth=False`` sends no API key."""
    if auth and not config.api_key:
        raise ToolError('FIPSIGN_API_KEY is not set. Add it to the "env" of this server in your MCP client configuration.')

    headers = {"X-API-Key": config.api_key} if auth else {}
    # Redirects are not followed (httpx's default): one would carry the API key to wherever it points.
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
            response = await client.request(method, config.base_url + path, headers=headers, json=body)
    except httpx.TimeoutException:
        maybe = " The request may have been processed anyway: check before repeating it." if method == "POST" else ""
        raise ToolError(f"FIPSign did not answer within {TIMEOUT_SECONDS:.0f} seconds.{maybe}") from None
    except httpx.HTTPError as exc:
        raise ToolError(f"Could not reach FIPSign at {config.base_url}: {exc}") from None

    try:
        data = response.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {"success": False, "error": f"HTTP {response.status_code}: the answer is not JSON"}

    retry_after = response.headers.get("retry-after", "")
    if response.status_code == 429 and retry_after.isdigit():
        data["retryAfterSeconds"] = int(retry_after)
    return response.status_code, data


def refused(status: int, data: dict[str, Any]) -> ToolError:
    error = data.get("error")
    return ToolError(error if isinstance(error, str) else f"HTTP {status}", {**data, "status": status})


async def call(config: Config, method: str, path: str, *, body: Any = None, auth: bool = True) -> dict[str, Any]:
    """A request that has to succeed: the body of the answer, or a ToolError."""
    status, data = await send(config, method, path, body=body, auth=auth)
    if not 200 <= status < 300 or data.get("success") is False:
        raise refused(status, data)
    return data
