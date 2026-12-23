"""The tools.

The same names, descriptions and input schemas are published by the JavaScript server (@fipsign/mcp): a change here
goes there too.

Limits are described for the model and enforced by the API. Token prices are set on the server and are not repeated
here: the cost table of the developer guide has them.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .api import ToolError, call, refused, send
from .config import Config
from .keys import CA_ALGORITHMS, create_key_file, read_public_key

TOOLS: list[dict[str, Any]] = [
    {
        "name": "fipsign_health",
        "title": "Service status",
        "description": "Check that the FIPSign service is reachable. Free. No API key needed.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_public_key",
        "title": "Public keys of the project",
        "description": "Get the public keys of the project of the API key: the current signing key, the retired keys still accepted, the algorithm (ML-DSA-44, 65 or 87), the issuer and the JWKS. Free.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_sign",
        "title": "Sign a token",
        "description": "Sign a token with the ML-DSA key of the project. \"sub\" says what the token is about (a user, an order, a device...), 128 characters at most. Whatever else is sent is signed with it and comes back on verify: \"email\" and \"role\" (256 characters each) and up to 10 custom fields (2048 characters in all; names starting with \"_\" are reserved). A token lives from 60 seconds to 24 hours, 1 hour by default: it is a short-lived credential, not a way to sign documents for the long term. Spends tokens. Returns the token object that fipsign_verify and fipsign_revoke take.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sub": {"type": "string", "description": "What the token is about, e.g. \"user_123\"."},
                "email": {"type": "string"},
                "role": {"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]},
                "expiresInSeconds": {"type": "integer", "description": "Lifetime: 60 to 86400 (24 hours). Default 3600."},
            },
            "required": ["sub"],
            "additionalProperties": True,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "fipsign_verify",
        "title": "Verify a token",
        "description": "Ask FIPSign whether a token is good: signature, expiry and revocation. Answers valid: true with the signed fields, or valid: false with the reason. Spends tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {
                    "type": "object",
                    "description": "The token object exactly as fipsign_sign returned it.",
                    "properties": {
                        "payload": {"type": "string"},
                        "signature": {"type": "string"},
                        "algorithm": {"type": "string"},
                        "issuedAt": {"type": "number"},
                    },
                    "required": ["payload", "signature", "algorithm", "issuedAt"],
                },
            },
            "required": ["token"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_revoke",
        "title": "Revoke a token",
        "description": "Revoke a token: FIPSign rejects it from now on. Permanent. Free. An expired token cannot be revoked, it is rejected already.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {
                    "type": "object",
                    "description": "The token object exactly as fipsign_sign returned it.",
                    "properties": {
                        "payload": {"type": "string"},
                        "signature": {"type": "string"},
                        "algorithm": {"type": "string"},
                        "issuedAt": {"type": "number"},
                    },
                    "required": ["payload", "signature", "algorithm", "issuedAt"],
                },
                "reason": {"type": "string", "description": "Why, 256 characters at most."},
            },
            "required": ["token"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_usage",
        "title": "Token balance",
        "description": "Token balance of the account and its history for the last 6 months. Free. Needs a \"Full access\" API key.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_generate_key_pair",
        "title": "Create a key pair",
        "description": "Create the ML-DSA key pair of a device or service that will get a certificate. The private key is written to a file on this computer and is never shown in the conversation. Returns the public key and the path of the file: pass that path as \"keyFile\" to fipsign_ca_issue. For a physical device, generate the key on the device itself instead. Free, runs locally.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "algorithm": {
                    "type": "string",
                    "enum": ["ML-DSA-65", "ML-DSA-87"],
                    "description": "Leave it out to use the algorithm of the CA of the project.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "fipsign_ca_issue",
        "title": "Issue a certificate",
        "description": "Issue a certificate from the CA of the project for a public key. A PQCert CA answers with a JSON certificate, an X.509 CA with a PEM. The CA certifies keys of its own algorithm (ML-DSA-65 or 87). Lifetime: 60 seconds to 10 years. Give the key as \"keyFile\" (from fipsign_generate_key_pair) or as \"publicKey\" (base64), one of the two. Spends tokens. Needs a \"Full access\" API key. meta.certId in the answer is the id that fipsign_ca_get_cert and fipsign_ca_revoke_cert take.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject": {
                    "type": "string",
                    "description": "Who the certificate is for, e.g. \"device-00123\". 256 characters at most.",
                },
                "keyFile": {"type": "string", "description": "Path returned by fipsign_generate_key_pair."},
                "publicKey": {"type": "string", "description": "Base64 ML-DSA public key, when it was not created here."},
                "expiresInSeconds": {"type": "integer", "description": "60 to 315360000 (10 years)."},
                "meta": {
                    "type": "object",
                    "description": "PQCert CAs only: up to 10 fields to put in the certificate.",
                },
                "organization": {
                    "type": "string",
                    "description": "X.509 CAs only: O of the certificate name, 64 characters at most.",
                },
                "organizationalUnit": {
                    "type": "string",
                    "description": "X.509 CAs only: OU of the certificate name, 64 characters at most.",
                },
            },
            "required": ["subject", "expiresInSeconds"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "fipsign_ca_revoke_cert",
        "title": "Revoke a certificate",
        "description": "Revoke a certificate. Permanent. Free. It is in the revocation list of its CA from now on. Needs a \"Full access\" API key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "certId": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_-]+$",
                    "description": "The id of the certificate (cert_...).",
                },
                "reason": {"type": "string", "description": "Why, 256 characters at most."},
            },
            "required": ["certId"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_ca_get_cert",
        "title": "Read a certificate",
        "description": "Get a certificate and its status now: revoked, expired, dates. Free.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "certId": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_-]+$",
                    "description": "The id of the certificate (cert_...).",
                },
            },
            "required": ["certId"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "fipsign_ca_get_crl",
        "title": "Revocation list",
        "description": "Get the signed revocation list of the CA of the project: the ids of its revoked certificates. Free. After a CA is replaced, pass \"caId\" for the list of an earlier one. A CA declared compromised has no list: none of its certificates should be accepted.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "caId": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_-]+$",
                    "description": "Leave it out for the CA that issues today.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
]


async def _health(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "GET", "/health", auth=False)


async def _public_key(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "GET", "/public-key")


async def _sign(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "POST", "/sign", body=args)


async def _verify(args: dict[str, Any], config: Config) -> Any:
    status, data = await send(config, "POST", "/verify", body={"token": args["token"]})
    # "not valid" is an answer, not a failure of the tool.
    if isinstance(data.get("valid"), bool):
        return data
    raise refused(status, data)


async def _revoke(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "POST", "/revoke", body=args)


async def _usage(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "GET", "/usage")


async def _generate_key_pair(args: dict[str, Any], config: Config) -> Any:
    algorithm = args.get("algorithm")
    chosen_by = "the request"
    if not algorithm:
        algorithm, chosen_by = "ML-DSA-65", "default: no API key to ask the CA with"
        if config.api_key:
            status, root = await send(config, "GET", "/ca/root")
            if status == 404:
                chosen_by = "default: the project has no CA"
            elif status == 200 and root.get("algorithm") in CA_ALGORITHMS:
                algorithm, chosen_by = root["algorithm"], "the project's CA"
            else:
                raise ToolError(
                    'Could not read the algorithm of the CA of the project. Pass "algorithm".',
                    {"status": status, "error": root.get("error")},
                )
    public_key, path = create_key_file(config.key_dir, algorithm)
    return {
        "algorithm": algorithm,
        "algorithmChosenBy": chosen_by,
        "publicKey": public_key,
        "keyFile": str(path),
        "note": 'The private key is in keyFile (the "secretKey" field, the form sign_challenge() of the FIPSign SDKs takes). '
        "Move it to the device it belongs to; do not paste it into a conversation.",
    }


async def _ca_issue(args: dict[str, Any], config: Config) -> Any:
    key_file, public_key = args.get("keyFile"), args.get("publicKey")
    if (key_file is None) == (public_key is None):
        raise ToolError('Give one of "keyFile" or "publicKey".')
    body = {name: value for name, value in args.items() if name not in ("keyFile", "publicKey")}
    body["publicKey"] = public_key if public_key is not None else read_public_key(config.key_dir, key_file)
    return await call(config, "POST", "/ca/issue", body=body)


async def _ca_revoke_cert(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "POST", "/ca/revoke", body=args)


async def _ca_get_cert(args: dict[str, Any], config: Config) -> Any:
    return await call(config, "GET", f"/ca/certificate/{quote(args['certId'], safe='')}")


async def _ca_get_crl(args: dict[str, Any], config: Config) -> Any:
    ca_id = args.get("caId")
    return await call(config, "GET", f"/ca/crl?caId={quote(ca_id, safe='')}" if ca_id else "/ca/crl")


HANDLERS = {
    "fipsign_health": _health,
    "fipsign_public_key": _public_key,
    "fipsign_sign": _sign,
    "fipsign_verify": _verify,
    "fipsign_revoke": _revoke,
    "fipsign_usage": _usage,
    "fipsign_generate_key_pair": _generate_key_pair,
    "fipsign_ca_issue": _ca_issue,
    "fipsign_ca_revoke_cert": _ca_revoke_cert,
    "fipsign_ca_get_cert": _ca_get_cert,
    "fipsign_ca_get_crl": _ca_get_crl,
}
