"""Hash creation, detection, and verification utilities for the lab."""

from __future__ import annotations

import hashlib
import hmac
import base64
import re
import secrets
from dataclasses import dataclass
from typing import Optional


HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True)
class HashInfo:
    algorithm: str
    confidence: str
    reason: str


class HashEngine:
    SUPPORTED = {"md5", "sha1", "sha256", "bcrypt", "scrypt", "argon2"}

    @staticmethod
    def detect_hash(hash_value: str) -> HashInfo:
        value = hash_value.strip()

        if value.startswith(("$2a$", "$2b$", "$2y$")) and len(value) >= 59:
            return HashInfo("bcrypt", "high", "bcrypt prefix and length match")

        if value.startswith("$argon2"):
            return HashInfo("argon2", "high", "argon2 prefix matched")

        if value.startswith("scrypt$"):
            return HashInfo("scrypt", "high", "password_security_lab scrypt format matched")

        if HEX_RE.match(value):
            if len(value) == 32:
                return HashInfo("md5", "medium", "32 hex characters")
            if len(value) == 40:
                return HashInfo("sha1", "medium", "40 hex characters")
            if len(value) == 64:
                return HashInfo("sha256", "medium", "64 hex characters")

        return HashInfo("unknown", "low", "no known signature matched")

    @staticmethod
    def hash_password(password: str, algorithm: str = "sha256") -> str:
        algorithm = algorithm.lower()
        if algorithm not in HashEngine.SUPPORTED:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        if algorithm == "bcrypt":
            try:
                import bcrypt
            except ImportError as exc:
                raise RuntimeError("bcrypt is optional. Install bcrypt to use this algorithm.") from exc
            return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

        if algorithm == "argon2":
            try:
                from argon2 import PasswordHasher
            except ImportError as exc:
                raise RuntimeError("argon2 is optional. Install argon2-cffi to use this algorithm.") from exc
            return PasswordHasher().hash(password)

        if algorithm == "scrypt":
            salt = secrets.token_bytes(16)
            n, r, p = 2**14, 8, 1
            derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
            return "scrypt${n}${r}${p}${salt}${digest}".format(
                n=n,
                r=r,
                p=p,
                salt=base64.b64encode(salt).decode("ascii"),
                digest=base64.b64encode(derived).decode("ascii"),
            )

        digest = hashlib.new(algorithm)
        digest.update(password.encode("utf-8"))
        return digest.hexdigest()

    @staticmethod
    def verify(candidate: str, target_hash: str, algorithm: Optional[str] = None) -> bool:
        algorithm = (algorithm or HashEngine.detect_hash(target_hash).algorithm).lower()
        if algorithm == "unknown":
            raise ValueError("Hash algorithm could not be detected. Choose one explicitly.")

        if algorithm == "bcrypt":
            try:
                import bcrypt
            except ImportError as exc:
                raise RuntimeError("bcrypt is optional. Install bcrypt to verify bcrypt hashes.") from exc
            return bcrypt.checkpw(candidate.encode("utf-8"), target_hash.encode("utf-8"))

        if algorithm == "argon2":
            try:
                from argon2 import PasswordHasher
                from argon2.exceptions import VerifyMismatchError
            except ImportError as exc:
                raise RuntimeError("argon2 is optional. Install argon2-cffi to verify argon2 hashes.") from exc
            try:
                return PasswordHasher().verify(target_hash, candidate)
            except VerifyMismatchError:
                return False

        if algorithm == "scrypt":
            try:
                _, n, r, p, salt, digest = target_hash.split("$", 5)
                derived = hashlib.scrypt(
                    candidate.encode("utf-8"),
                    salt=base64.b64decode(salt),
                    n=int(n),
                    r=int(r),
                    p=int(p),
                    dklen=32,
                )
                return hmac.compare_digest(base64.b64encode(derived).decode("ascii"), digest)
            except (ValueError, TypeError):
                return False

        candidate_hash = HashEngine.hash_password(candidate, algorithm)
        return hmac.compare_digest(candidate_hash.lower(), target_hash.strip().lower())
