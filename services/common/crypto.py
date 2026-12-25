"""Cryptographic utilities: password hashing, TOTP, Fernet encryption, warning signing, key rotation."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

import pyotp
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from services.common.config import Settings

COMMON_WEAK_PASSWORDS = {
    "password",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "admin123",
    "letmein",
    "welcome",
    "passw0rd",
    "mausam123",
    "india123",
    "1234567890",
    "password123",
}


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Reject weak passwords based on length, character classes, and common list."""
    if not password or len(password) < 10:
        return False, "Password must be at least 10 characters long"
    if password.lower() in COMMON_WEAK_PASSWORDS:
        return False, "Password is in the known weak password list"
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    if not (has_upper and has_lower and has_digit and has_symbol):
        return (
            False,
            "Password must include uppercase, lowercase, digit, and special character",
        )
    return True, "OK"


def hash_password(password: str) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 and a 16-byte random salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000)
    return f"pbkdf2_sha256$210000${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of PBKDF2-HMAC-SHA256 password hash."""
    try:
        algo, iters_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        salt = base64.b64decode(salt_b64)
        expected_dk = base64.b64decode(dk_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(dk, expected_dk)
    except Exception:
        return False


def _get_fernet(key_str: str | None = None) -> Fernet:
    raw = (key_str or Settings.DATA_ENCRYPTION_KEY).encode("utf-8")
    try:
        return Fernet(raw)
    except Exception:
        derived = base64.urlsafe_b64encode(hashlib.sha256(raw).digest())
        return Fernet(derived)


def encrypt_sensitive(plaintext: str) -> str:
    """Encrypt sensitive fields (TOTP secrets, subscriber contacts) at rest."""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_sensitive(ciphertext: str) -> str:
    """Decrypt sensitive fields at rest."""
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return ""


def hash_lookup(value: str) -> str:
    """Deterministic keyed hash for querying encrypted fields without exposing plaintext."""
    return hmac.new(
        Settings.APP_SECRET_KEY.encode("utf-8"),
        value.strip().lower().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_totp(secret: str, code: str) -> bool:
    """Verify RFC 6238 6-digit TOTP code with +/- 1 step tolerance."""
    if not secret or not code:
        return False
    clean = code.strip().replace(" ", "")
    if not clean.isdigit() or len(clean) != 6:
        return False
    return pyotp.TOTP(secret).verify(clean, valid_window=1)


def current_totp(secret: str) -> str:
    """Return current TOTP code for local admin/test usage."""
    return pyotp.TOTP(secret).now()


def _ed25519_private_key(secret: str | None = None) -> Ed25519PrivateKey:
    seed_material = (secret or Settings.WARNING_SIGNING_SECRET).encode("utf-8")
    seed = hashlib.sha256(b"mausam-ed25519-v1:" + seed_material).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def get_public_key_hex(secret: str | None = None) -> str:
    """Return hex-encoded Ed25519 public key for independent citizen/client verification."""
    pub = _ed25519_private_key(secret).public_key()
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def get_public_key_fingerprint(secret: str | None = None) -> str:
    return hashlib.sha256(bytes.fromhex(get_public_key_hex(secret))).hexdigest()[:16]


def sign_payload(payload: dict[str, Any], secret: str | None = None) -> str:
    """Create canonical Ed25519 signature for warnings and weather cache records."""
    priv = _ed25519_private_key(secret)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return priv.sign(canonical.encode("utf-8")).hex()


def verify_payload_signature(
    payload: dict[str, Any],
    signature: str,
    secret: str | None = None,
    public_key_hex: str | None = None,
) -> bool:
    """Verify Ed25519 signature using an explicit public key or the active secret's public key."""
    if not signature:
        return False
    try:
        pub_bytes = bytes.fromhex(public_key_hex or get_public_key_hex(secret))
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        pub.verify(bytes.fromhex(signature), canonical.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def sha256_file(path: os.PathLike[str] | str) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_token(nbytes: int = 32) -> str:
    """Generate cryptographically secure URL-safe token."""
    return secrets.token_urlsafe(nbytes)


def rotate_runtime_keys() -> dict[str, str]:
    """Rotate in-process app session key and warning signing key on compromise response."""
    new_app_key = secrets.token_hex(32)
    new_warn_key = secrets.token_hex(32)
    Settings.APP_SECRET_KEY = new_app_key
    Settings.WARNING_SIGNING_SECRET = new_warn_key
    return {
        "rotated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "app_key_fingerprint": hashlib.sha256(new_app_key.encode()).hexdigest()[:12],
        "warning_key_fingerprint": hashlib.sha256(new_warn_key.encode()).hexdigest()[:12],
    }
