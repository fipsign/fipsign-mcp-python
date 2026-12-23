"""Key pairs of devices and services, kept in files."""

from __future__ import annotations

import base64
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey

from .api import ToolError

CA_ALGORITHMS = {"ML-DSA-65": MLDSA65PrivateKey, "ML-DSA-87": MLDSA87PrivateKey}


def create_key_file(key_dir: Path, algorithm: str) -> tuple[str, Path]:
    """A new key pair, written to a file only its owner can read.

    The private key is kept as its 32-byte seed, which sign_challenge() of both FIPSign SDKs takes. It is never
    returned: what a tool returns ends up in the conversation.
    """
    private_key = CA_ALGORITHMS[algorithm].generate()
    public_key = base64.b64encode(private_key.public_key().public_bytes_raw()).decode()
    content = {
        "algorithm": algorithm,
        "publicKey": public_key,
        "secretKey": base64.b64encode(private_key.private_bytes_raw()).decode(),
        "createdAt": datetime.now(timezone.utc).isoformat(),
    }
    path = key_dir / f"{algorithm.lower()}-{int(time.time() * 1000)}-{secrets.token_hex(4)}.key.json"
    try:
        key_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(content, file, indent=2)
            file.write("\n")
    except OSError as exc:
        raise ToolError(f"Could not write the key file in {key_dir}: {exc}") from None
    return public_key, path


def read_public_key(key_dir: Path, file: str) -> str:
    """The public key of a file written by create_key_file(). No other file of the computer can be read through this."""
    try:
        path = Path(file).resolve(strict=True)
        inside = path.is_relative_to(key_dir.resolve(strict=True))
    except (OSError, ValueError):
        inside = False
    if not inside:
        raise ToolError(f'"keyFile" must be a file written by fipsign_generate_key_pair, in {key_dir}')
    try:
        public_key = json.loads(path.read_text(encoding="utf-8"))["publicKey"]
        if isinstance(public_key, str):
            return public_key
    except (OSError, ValueError, KeyError, TypeError):
        pass  # reported below, without the content of the file
    raise ToolError(f"{file} is not a key file of fipsign_generate_key_pair")
