"""The configuration, from environment variables."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Config:
    api_key: str
    base_url: str
    key_dir: Path
    """Where generate_key_pair writes private keys."""


def load_config(env: Mapping[str, str]) -> Config:
    base_url = (env.get("FIPSIGN_BASE_URL") or "https://api.fipsign.dev").rstrip("/")
    url = urlsplit(base_url)
    local = url.hostname in ("localhost", "127.0.0.1", "::1")
    if not url.hostname or not (url.scheme == "https" or (url.scheme == "http" and local)):
        raise ValueError("FIPSIGN_BASE_URL must use https (http only for localhost): the API key travels with every request")
    key_dir = env.get("FIPSIGN_KEY_DIR")
    return Config(
        api_key=env.get("FIPSIGN_API_KEY", ""),
        base_url=base_url,
        key_dir=Path(key_dir) if key_dir else Path.home() / ".fipsign" / "keys",
    )
