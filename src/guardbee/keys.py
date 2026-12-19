"""Keyring: kid -> secret. Several kids verify, exactly one signs."""
import os
from typing import Mapping, Optional

MIN_KEY_BYTES = 32


class Keyring:
    def __init__(self, keys: Mapping[str, bytes], signing_kid: str):
        for kid, key in keys.items():
            if type(kid) is not str or not kid:
                raise ValueError("key id must be a non-empty str")
            if type(key) is not bytes or len(key) < MIN_KEY_BYTES:
                raise ValueError(f"key {kid!r} must be at least {MIN_KEY_BYTES} bytes")
        if signing_kid not in keys:
            raise ValueError("signing_kid is not in keys")
        self._keys = dict(keys)
        self._signing_kid = signing_kid

    def signing(self) -> tuple:
        return self._signing_kid, self._keys[self._signing_kid]

    def get(self, kid) -> Optional[bytes]:
        return self._keys.get(kid) if type(kid) is str else None

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Optional["Keyring"]:
        secret = env.get("GUARDBEE_SECRET")
        if secret is None:
            return None
        return cls({"k1": secret.encode("utf-8")}, "k1")
