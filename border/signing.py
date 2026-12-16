"""Real Ed25519 signatures over Border records, plus the trust file that checks them.

Border documents that carry a ``signature`` (authority receipts, human-control
events, Mandate records, delegation hops) are signed over their canonical JSON
form with the ``signature`` field removed, under a fixed domain-separation
prefix. Admission receipts are authenticated through the existing DSSE stamp
(``border.dsse``), not through this module.

Trust is never taken from the bundle being checked. A verifier supplies a
``TrustedKeys`` file naming which public keys it accepts for each role.

Nothing here is a production key-management system. Private deployments own
their keys and signer backends.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .admission import AdmissionError
from .jcs import canonicalize

SIGNATURE_DOMAIN = b"border-document-signature/v1\n"
TRUSTED_KEYS_SCHEMA = "border-trusted-keys/v1"
ROLES = ("authority", "control", "border", "mandate", "delegation", "policy", "gate")  # policy: fix C1; gate: Gate decision records


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - depends on optional extras
        raise AdmissionError("install cryptography (pip install '.[conformance]') for signatures") from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def signing_payload(document: Mapping[str, Any]) -> bytes:
    """Bytes that are signed: domain prefix + JCS of the document without ``signature``."""

    material = {key: value for key, value in document.items() if key != "signature"}
    return SIGNATURE_DOMAIN + canonicalize(material)


def generate_private_key(seed: bytes | None = None):
    """New Ed25519 private key; a 32-byte ``seed`` makes it deterministic (fixtures only)."""

    _, _, private_cls, _ = _crypto()
    if seed is None:
        return private_cls.generate()
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    return private_cls.from_private_bytes(seed)


def fixture_seed(label: str) -> bytes:
    """Deterministic, NON-SECRET seed for committed test fixtures."""

    return hashlib.sha256(("border-fixture-key-not-secret:" + label).encode()).digest()


def public_key_bytes(private_key) -> bytes:
    _, serialization, _, _ = _crypto()
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )


def sign_document(document: Mapping[str, Any], key_id: str, private_key) -> dict[str, Any]:
    """Return a copy of ``document`` carrying ``key_id`` and a real Ed25519 ``signature``."""

    if not key_id:
        raise AdmissionError("key_id is required to sign a document")
    signed = copy.deepcopy(dict(document))
    signed["key_id"] = key_id
    signed.pop("signature", None)
    signature = private_key.sign(signing_payload(signed))
    signed["signature"] = base64.b64encode(signature).decode("ascii")
    return signed


def verify_document(document: Mapping[str, Any], keys: Mapping[str, bytes]) -> tuple[bool, str]:
    """Check ``document['signature']`` against ``keys`` (key id -> raw public key)."""

    InvalidSignature, _, _, public_cls = _crypto()
    key_id, signature = document.get("key_id"), document.get("signature")
    if not isinstance(key_id, str) or not key_id:
        return False, "document has no key_id"
    if not isinstance(signature, str) or not signature:
        return False, "document has no signature"
    raw = keys.get(key_id)
    if raw is None:
        return False, f"key_id {key_id!r} is not in the trusted keys for this role"
    try:
        sig = base64.b64decode(signature, validate=True)
        # fix L1 (2026-12-16): only the canonical base64 text of the signature is accepted
        if base64.b64encode(sig).decode("ascii") != signature:
            return False, "signature is not canonical base64 (malleable spelling refused)"
        public_cls.from_public_bytes(raw).verify(sig, signing_payload(document))
    except (InvalidSignature, ValueError, binascii.Error):
        return False, "signature does not verify (document altered, wrong key, or not a real signature)"
    return True, ""


def document_verifier(keys: Mapping[str, bytes]) -> Callable[[dict[str, Any]], bool]:
    """Callback shape used by ``BorderAdmissionController`` and intent continuity."""

    return lambda document: verify_document(document, keys)[0]


@dataclass(frozen=True)
class TrustedKeys:
    """Public keys a verifier accepts, by role. Raw 32-byte Ed25519 keys."""

    keys: Mapping[str, Mapping[str, bytes]] = field(default_factory=dict)

    def role(self, name: str) -> Mapping[str, bytes]:
        return self.keys.get(name, {})

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": TRUSTED_KEYS_SCHEMA,
            "keys": {
                role: {kid: {"alg": "ed25519", "public_key": base64.b64encode(raw).decode()}
                       for kid, raw in sorted(entries.items())}
                for role, entries in sorted(self.keys.items())
            },
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "TrustedKeys":
        if data.get("schema") != TRUSTED_KEYS_SCHEMA:
            raise ValueError(f"trusted keys file must have schema {TRUSTED_KEYS_SCHEMA}")
        roles: dict[str, dict[str, bytes]] = {}
        for role, entries in (data.get("keys") or {}).items():
            if role not in ROLES:
                raise ValueError(f"unknown key role {role!r}")
            roles[role] = {}
            for kid, entry in entries.items():
                if entry.get("alg") != "ed25519":
                    raise ValueError(f"key {kid!r}: only ed25519 is supported")
                raw = base64.b64decode(entry["public_key"], validate=True)
                if len(raw) != 32:
                    raise ValueError(f"key {kid!r}: Ed25519 public key must be 32 bytes")
                roles[role][kid] = raw
        return cls(roles)

    @classmethod
    def load(cls, path: str | Path) -> "TrustedKeys":
        return cls.from_json(json.loads(Path(path).read_text(encoding="utf-8")))
