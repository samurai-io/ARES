import hashlib
import hmac
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

_passwords = PasswordHasher(
    time_cost=3, memory_cost=65_536, parallelism=2, hash_len=32, salt_len=16
)
_dummy_hash = _passwords.hash(secrets.token_urlsafe(32))


def validate_password(password: str) -> None:
    if len(password) < 14 or not re.search(r"[a-z]", password) or not re.search(r"[A-Z]", password):
        raise ValueError(
            "Use at least 14 characters with upper- and lowercase letters, a number, and a symbol"
        )
    if not re.search(r"\d", password) or not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError(
            "Use at least 14 characters with upper- and lowercase letters, a number, and a symbol"
        )


def hash_password(password: str) -> str:
    validate_password(password)
    return _passwords.hash(password)


def verify_password(password: str, encoded: str | None) -> bool:
    target = encoded or _dummy_hash
    try:
        valid = _passwords.verify(target, password)
    except (VerifyMismatchError, InvalidHashError):
        return False
    return bool(valid and encoded)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def csrf_matches(cookie: str | None, supplied: str | None) -> bool:
    return bool(cookie and supplied and hmac.compare_digest(cookie, supplied))
