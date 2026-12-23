"""The server as a client sees it: started over stdio, against a stand-in for the API."""

from __future__ import annotations

import asyncio
import base64
import json
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey
from mcp import Client, StdioServerParameters


class FakeApi:
    """answers[(method, path)] = (status, body, headers); anything else answers {"success": true}."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.answers: dict[tuple[str, str], tuple] = {}
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def answer(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                api.requests.append(
                    {"route": f"{self.command} {self.path}", "key": self.headers.get("X-API-Key"), "body": json.loads(raw) if raw else None}
                )
                status, body, *headers = api.answers.get((self.command, self.path), (200, {"success": True}))
                self.send_response(status)
                for name, value in (headers[0] if headers else {}).items():
                    self.send_header(name, value)
                data = json.dumps(body).encode()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def api():
    fake = FakeApi()
    yield fake
    fake.server.shutdown()


@pytest.fixture
def server(api, tmp_path):
    """Runs ``scenario(use, client)`` against a server started with ``env``."""

    def run(scenario, **env):
        environment = {"FIPSIGN_BASE_URL": api.url, "FIPSIGN_KEY_DIR": str(tmp_path / "keys"), "NO_PROXY": "127.0.0.1", **env}
        params = StdioServerParameters(command=sys.executable, args=["-m", "fipsign_mcp.server"], env=environment)

        async def main():
            async with Client(params) as client:

                async def use(name, arguments=None):
                    result = await client.call_tool(name, arguments or {})
                    return result.is_error, json.loads(result.content[0].text), result.content[0].text

                await scenario(use, client)

        asyncio.run(main())

    return run


KEY = {"FIPSIGN_API_KEY": "pqa_test"}


def test_publishes_11_tools_and_marks_the_ones_that_revoke(server):
    async def scenario(use, client):
        tools = (await client.list_tools()).tools
        assert len(tools) == 11
        assert sorted(t.name for t in tools if t.annotations.destructive_hint) == ["fipsign_ca_revoke_cert", "fipsign_revoke"]

    server(scenario, **KEY)


def test_signs_with_every_field_and_the_lifetime_asked_for(server, api):
    arguments = {"sub": "user_1", "role": ["admin"], "orderId": "o-1", "expiresInSeconds": 600}

    async def scenario(use, client):
        await use("fipsign_sign", arguments)

    server(scenario, **KEY)
    assert api.requests == [{"route": "POST /sign", "key": "pqa_test", "body": arguments}]


def test_a_token_that_is_not_valid_is_an_answer_not_an_error(server, api):
    api.answers[("POST", "/verify")] = (401, {"success": False, "valid": False, "error": "Token has been revoked"})

    async def scenario(use, client):
        failed, data, _ = await use("fipsign_verify", {"token": {"payload": "p", "signature": "s", "algorithm": "ML-DSA-65", "issuedAt": 1}})
        assert not failed and data["valid"] is False

    server(scenario, **KEY)


def test_a_refusal_of_the_api_is_an_error_with_status_code_and_when_to_retry(server, api):
    api.answers[("POST", "/sign")] = (429, {"success": False, "error": "Rate limit exceeded", "code": "slow_down"}, {"Retry-After": "7"})

    async def scenario(use, client):
        failed, data, _ = await use("fipsign_sign", {"sub": "x"})
        assert failed
        assert (data["error"], data["status"], data["code"], data["retryAfterSeconds"]) == ("Rate limit exceeded", 429, "slow_down", 7)

    server(scenario, **KEY)


def test_refuses_arguments_that_do_not_fit_without_calling_the_api(server, api):
    async def scenario(use, client):
        for name, arguments in [
            ("fipsign_ca_get_cert", {"certId": "../../usage"}),
            ("fipsign_ca_get_crl", {"caId": "a&keyId=b"}),
            ("fipsign_sign", {}),
            ("fipsign_usage", {"unexpected": True}),
        ]:
            failed, _, _ = await use(name, arguments)
            assert failed, name

    server(scenario, **KEY)
    assert api.requests == []


def test_without_an_api_key_health_works_and_the_rest_says_what_is_missing(server, api):
    api.answers[("GET", "/health")] = (200, {"success": True, "status": "ok"})

    async def scenario(use, client):
        assert (await use("fipsign_health"))[1]["status"] == "ok"
        failed, data, _ = await use("fipsign_sign", {"sub": "x"})
        assert failed and "FIPSIGN_API_KEY" in data["error"]

    server(scenario)
    assert [request["key"] for request in api.requests] == [None]


@pytest.mark.parametrize("algorithm, private_key", [("ML-DSA-65", MLDSA65PrivateKey), ("ML-DSA-87", MLDSA87PrivateKey)])
def test_key_pair_for_the_ca_of_the_project_keeps_the_private_key_out_of_the_answer(server, api, algorithm, private_key):
    api.answers[("GET", "/ca/root")] = (200, {"success": True, "algorithm": algorithm})
    api.answers[("POST", "/ca/issue")] = (200, {"success": True, "meta": {"certId": "cert_1"}})

    async def scenario(use, client):
        _, data, text = await use("fipsign_generate_key_pair")
        assert data["algorithm"] == algorithm
        path = Path(data["keyFile"])
        content = json.loads(path.read_text())
        assert content["secretKey"] not in text
        if sys.platform != "win32":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        # The seed in the file is the private half of the public key that was returned.
        public = private_key.from_seed_bytes(base64.b64decode(content["secretKey"])).public_key().public_bytes_raw()
        assert base64.b64encode(public).decode() == data["publicKey"]

        await use("fipsign_ca_issue", {"subject": "device-1", "keyFile": data["keyFile"], "expiresInSeconds": 3600})
        assert api.requests[-1]["body"] == {"subject": "device-1", "expiresInSeconds": 3600, "publicKey": data["publicKey"]}

    server(scenario, **KEY)


def test_does_not_guess_the_algorithm_when_the_ca_cannot_be_read(server, api):
    async def scenario(use, client):
        api.answers[("GET", "/ca/root")] = (500, {"success": False, "error": "boom"})
        assert (await use("fipsign_generate_key_pair"))[0]
        api.answers[("GET", "/ca/root")] = (404, {"success": False, "error": "No active CA"})
        assert (await use("fipsign_generate_key_pair"))[1]["algorithm"] == "ML-DSA-65"

    server(scenario, **KEY)


def test_reads_no_key_file_outside_the_key_folder(server, api, tmp_path):
    outside = tmp_path / "other.json"
    outside.write_text(json.dumps({"publicKey": "AAAA"}))

    async def scenario(use, client):
        assert (await use("fipsign_ca_issue", {"subject": "x", "keyFile": str(outside), "expiresInSeconds": 3600}))[0]

    server(scenario, **KEY)
    assert api.requests == []


def test_asks_for_exactly_one_of_key_file_and_public_key(server, api):
    async def scenario(use, client):
        for arguments in [{}, {"keyFile": "a", "publicKey": "b"}]:
            assert (await use("fipsign_ca_issue", {"subject": "x", "expiresInSeconds": 3600, **arguments}))[0]

    server(scenario, **KEY)
    assert api.requests == []


def test_does_not_follow_a_redirect_with_the_api_key(server, api):
    api.answers[("GET", "/usage")] = (302, {}, {"Location": f"{api.url}/elsewhere"})

    async def scenario(use, client):
        assert (await use("fipsign_usage"))[0]

    server(scenario, **KEY)
    assert [request["route"] for request in api.requests] == ["GET /usage"]


def test_does_not_start_with_an_address_that_would_send_the_api_key_in_the_clear():
    run = subprocess.run(
        [sys.executable, "-m", "fipsign_mcp.server"],
        env={"FIPSIGN_BASE_URL": "http://api.fipsign.dev"},
        input="",
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert run.returncode == 1 and "https" in run.stderr
