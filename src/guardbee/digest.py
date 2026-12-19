"""Length-prefixed encoding and domain-separated HMAC digests."""
import hashlib
import hmac
import json
import struct


def encode(*fields: str | bytes) -> bytes:
    out = b""
    for f in fields:
        b = f.encode("utf-8") if isinstance(f, str) else f
        out += struct.pack(">I", len(b)) + b
    return out


def check_arg_types(args: dict) -> None:
    for k, v in args.items():
        if type(v) not in (str, int, bool, type(None)):  # exact: subclasses could override __eq__/__hash__
            raise ValueError(f"argument {k!r} has unsupported type {type(v).__name__}")


def canonical_args(args: dict) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _mac(key: bytes, *fields: str) -> str:
    return hmac.new(key, encode(*fields), hashlib.sha256).hexdigest()


def action_digest(key: bytes, tool: str, args: dict) -> str:
    return _mac(key, "guardbee-act-v1", tool, canonical_args(args))


def confirm_id(key: bytes, jti: str, action: str) -> str:
    return _mac(key, "guardbee-confirm-v1", jti, action)


def idempotency_key(key: bytes, approval_id: str, action: str) -> str:
    return _mac(key, "guardbee-idem-v1", approval_id, action)
