"""Build admission and intent-continuity fixtures from live Border code with real signatures.

Nothing in the output is a placeholder: authority receipts, human-control events,
Mandate and delegation records are Ed25519-signed (``border.signing``); the
admission receipt is issued by ``BorderAdmissionController``; the admission
stamp is a real DSSE envelope. Used by the tests, the demos and the committed
conformance example.

Committed fixtures use deterministic seeds that are labelled NON-SECRET.
Regenerate the committed example with::

    python -m border.signed_fixtures --out conformance --now 2026-12-11T20:00:00Z
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .admission import BorderAdmissionController, document_digest, policy_digest
from .dsse import ed25519_verifier, admission_statement, ed25519_signer, sign_envelope
from .signing import (
    TrustedKeys, document_verifier, fixture_seed, generate_private_key,
    public_key_bytes, sign_document,
)

DECISION_POINT = "gate:payments-api"
KEY_IDS = {
    "authority": "authority-key-1", "control": "human-authority-key-1",
    "border": "border-stamp-key-1", "mandate": "owner:acme",
    "delegation": "delegation-key-1",
    "policy": "operator-policy-key-1",
}


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _keys(label: str, roles: tuple[str, ...]):
    private = {role: generate_private_key(fixture_seed(f"{label}:{role}")) for role in roles}
    trusted = TrustedKeys({role: {KEY_IDS[role]: public_key_bytes(key)} for role, key in private.items()})
    return private, trusted


@dataclass
class SignedAdmission:
    bundle: dict[str, Any]
    trusted: TrustedKeys
    private_keys: dict[str, Any]
    controller: BorderAdmissionController
    declaration: dict[str, Any]
    authority: dict[str, Any]
    policy: dict[str, Any]
    control: dict[str, Any] | None
    now: datetime


def build_signed_admission(now: datetime | None = None, *, with_control: bool = True,
                           label: str = "underwriting-example") -> SignedAdmission:
    """Admit one action through the real controller and return a signed, checkable bundle."""

    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    private, trusted = _keys(label, ("authority", "control", "border", "policy"))
    action = {"type": "payment.release", "target": "vendor.example/invoices/123",
              "payload_digest": document_digest({"invoice": "123", "amount_minor": 8700})}
    declaration = {
        "schema": "trip-declaration/v1", "request_id": "req-1", "subject_id": "agent-1",
        "principal_id": "human-1", "delegation_id": "del-1",
        "manifest_digest": document_digest({"agent": "agent-1", "tools": ["payment.release"]}),
        "purpose": "Release one approved vendor payment for invoice 123", "action": action,
        "created_at": _iso(now - timedelta(minutes=1)), "not_before": _iso(now - timedelta(minutes=1)),
        "expires_at": _iso(now + timedelta(hours=1)), "nonce": "0123456789abcdef",
        "audience": "payments.example",
    }
    authority = sign_document({
        "receipt_id": "authority-1", "request_id": "req-1", "subject_id": "agent-1",
        "principal_id": "human-1", "delegation_id": "del-1", "action_digest": document_digest(action),
        "status": "active", "decision": "allow", "not_before": _iso(now - timedelta(minutes=5)),
        "expires_at": _iso(now + timedelta(minutes=30)), "issued_at": _iso(now - timedelta(minutes=2)),
    }, KEY_IDS["authority"], private["authority"])
    policy = {
        "policy_id": "payments-routes", "policy_version": "7", "audience": "payments.example",
        "permitted_routes": [{"action_type": "payment.release", "target": "vendor.example/invoices/123"}],
        "requires_human_approval": with_control, "override_permitted": False,
    }
    policy["policy_digest"] = policy_digest(policy)
    from .policy_attestation import sign_policy  # fix C1: operator-signed policy
    policy_attestation = sign_policy(policy, KEY_IDS["policy"], ed25519_signer(private["policy"]))
    control = None
    if with_control:
        control = sign_document({
            "schema": "human-control/v1", "event_id": "control-1", "mode": "approval",
            "human_id": "human-1", "role": "owner", "authority_ref": "human-authority-1",
            "subject_id": "agent-1", "request_id": "req-1", "action_digest": document_digest(action),
            "original_decision": "secondary", "reason": "Reviewed exact payment request",
            "not_before": _iso(now - timedelta(minutes=1)), "expires_at": _iso(now + timedelta(minutes=10)),
            "nonce": "fedcba9876543210", "policy_version": "7",
            "authentication_digest": document_digest({"method": "webauthn", "human": "human-1"}),
            "co_approvers": [],
        }, KEY_IDS["control"], private["control"])
    controller = BorderAdmissionController(
        verify_authority=document_verifier(trusted.role("authority")),
        verify_control=document_verifier(trusted.role("control")),
        # Deployer-owned decision: who may approve what. Here, only the named owner.
        human_is_authorized=lambda event: (event["human_id"], event["role"]) == ("human-1", "owner"),
        clock=lambda: now,
        verify_policy=ed25519_verifier(dict(trusted.role("policy"))),
    )
    result = controller.admit(declaration, authority, policy, control, policy_attestation)
    if result.outcome != "admit":  # pragma: no cover - fixture construction bug
        raise RuntimeError(f"fixture was not admitted: {result.reason_codes}")
    stamp = sign_envelope(
        admission_statement(result.receipt, DECISION_POINT), KEY_IDS["border"],
        ed25519_signer(private["border"]),
    )
    bundle = {"admission_receipt": result.receipt, "stamp": stamp, "declaration": declaration,
              "authority": authority, "policy": policy, "policy_attestation": policy_attestation}
    if control is not None:
        bundle["control_event"] = control
    return SignedAdmission(bundle, trusted, private, controller, declaration, authority, policy, control, now)


# --- intent continuity (Mandate -> delegation hops -> one exact effect) -------


def _scope(max_amount: int) -> dict[str, Any]:
    return {
        "actions": ["http.request"], "destinations": ["https://vendor.example/payments"],
        "methods": ["POST"], "resources": ["invoice:123"], "body_digests": ["sha256:" + "a" * 64],
        "payment_networks": ["eip155:8453"], "payment_assets": ["USDC"],
        "payment_recipients": ["0xvendor"], "max_payment_amount_minor": max_amount,
    }


@dataclass
class SignedContinuity:
    mandate: dict[str, Any]
    delegations: list[dict[str, Any]]
    effect: dict[str, Any]
    trusted: TrustedKeys
    private_keys: dict[str, Any]
    now: datetime

    def verifiers(self) -> dict[str, Any]:
        return {"verify_mandate": document_verifier(self.trusted.role("mandate")),
                "verify_delegation": document_verifier(self.trusted.role("delegation"))}


def build_signed_continuity(now: datetime | None = None, *, label: str = "continuity-example") -> SignedContinuity:
    """Owner -> master-hand -> research -> payments, every record really signed."""

    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    private, trusted = _keys(label, ("mandate", "delegation", "border"))
    mandate = sign_document({
        "schema": "mandate/v0.1", "mandate_id": "mandate:invoice-123", "owner_id": "owner:acme",
        "actor_id": "agent:master-hand", "actor_key_thumbprint": "key:master-hand",
        "machine_id": "machine:control", "task_id": "task:invoice-123", "audience": "vendor.example",
        "scope": _scope(10000), "not_before": _iso(now - timedelta(minutes=10)),
        "expires_at": _iso(now + timedelta(minutes=30)), "issued_at": _iso(now - timedelta(minutes=11)),
        "nonce": "mandate-nonce-0001",
    }, KEY_IDS["mandate"], private["mandate"])

    def hop(parent, **kw):
        return sign_document({
            "schema": "mandate-delegation/v0.1", "hop_id": kw["hop_id"],
            "from_actor_id": kw["source"], "from_actor_key_thumbprint": kw["source_key"],
            "to_actor_id": kw["target"], "to_actor_key_thumbprint": kw["target_key"],
            "to_machine_id": kw["machine"], "task_id": "task:invoice-123", "audience": "vendor.example",
            "parent_digest": document_digest(parent), "protocol_in": kw["protocol_in"],
            "protocol_out": kw["protocol_out"], "scope": _scope(kw["max_amount"]),
            "not_before": _iso(now - timedelta(minutes=5)),
            "expires_at": _iso(now + timedelta(minutes=kw["minutes"])),
            "issued_at": _iso(now - timedelta(minutes=6)), "nonce": kw["nonce"],
        }, KEY_IDS["delegation"], private["delegation"])

    first = hop(mandate, hop_id="hop:a2a-1", source="agent:master-hand", source_key="key:master-hand",
                target="agent:research", target_key="key:research", machine="machine:agent-1",
                protocol_in="owner", protocol_out="a2a", max_amount=9500,
                nonce="delegation-nonce-0001", minutes=20)
    second = hop(first, hop_id="hop:mcp-2", source="agent:research", source_key="key:research",
                 target="agent:payments", target_key="key:payments", machine="machine:gateway-1",
                 protocol_in="a2a", protocol_out="mcp+x402", max_amount=9000,
                 nonce="delegation-nonce-0002", minutes=10)
    effect = {
        "task_id": "task:invoice-123", "actor_id": "agent:payments", "actor_key_thumbprint": "key:payments",
        "machine_id": "machine:gateway-1", "action": "http.request",
        "destination": "https://vendor.example/payments", "method": "POST", "resource": "invoice:123",
        "body_digest": "sha256:" + "a" * 64,
        "payment": {"network": "eip155:8453", "asset": "USDC", "recipient": "0xvendor", "amount_minor": 8700},
    }
    return SignedContinuity(mandate, [first, second], effect, trusted, private, now)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the signed underwriting example bundle and its public keys")
    parser.add_argument("--out", type=Path, default=Path("conformance"))
    parser.add_argument("--now", default="2026-12-11T20:00:00Z", help="fixture time (RFC 3339, UTC)")
    args = parser.parse_args(argv)
    now = datetime.fromisoformat(args.now.replace("Z", "+00:00"))
    built = build_signed_admission(now)
    (args.out / "underwriting-example-bundle.json").write_text(
        json.dumps(built.bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.out / "underwriting-example-keys.json").write_text(
        json.dumps(built.trusted.to_json(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {args.out}/underwriting-example-bundle.json and underwriting-example-keys.json "
          "(public keys only; fixture seeds are deterministic and NOT secret)")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
