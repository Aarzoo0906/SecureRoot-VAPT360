"""Print a PostgreSQL SCRAM-SHA-256 verifier for a password read from stdin (P0-1 role setup).

    python -I scram_verifier.py < password-file      # prints SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>

The plaintext password never reaches the database server (or its statement log): CREATE ROLE ... PASSWORD
receives the verifier, which PostgreSQL stores as is. Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sys

ITERATIONS = 4096


def scram_sha256_verifier(password: str, salt: bytes | None = None, iterations: int = ITERATIONS) -> str:
    if not password:
        raise ValueError("empty password")
    salt = os.urandom(16) if salt is None else salt
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


if __name__ == "__main__":
    secret = sys.stdin.readline().rstrip("\r\n")
    print(scram_sha256_verifier(secret))
