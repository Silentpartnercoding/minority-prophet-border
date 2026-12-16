"""Fail-closed admission binding for declarations, authority, policy, and human control."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from .jcs import canonicalize


class AdmissionError(ValueError):
    """A non-overridable admission-integrity failure."""


def canonical_json(value: object) -> bytes:
    """Backward-compatible alias for the restricted RFC 8785 profile."""

    return canonicalize(value)


def document_digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value)).hexdigest()


def policy_digest(policy: dict[str, Any]) -> str:
    """Digest of a runtime policy, excluding its own ``policy_digest`` field.

    This is the single definition used by admission, Gate-context verification
    and the underwriting check, so all three agree on what a policy digest is.
    """

    return document_digest({key: value for key, value in policy.items() if key != "policy_digest"})


def _time(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise AdmissionError(f"{field} must be an RFC 3339 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdmissionError(f"invalid {field}") from exc
    if parsed.tzinfo is None:
        raise AdmissionError(f"{field} must include a timezone")
    return parsed


def _required(record: dict[str, Any], fields: tuple[str, ...], label: str) -> None:
    missing = [field for field in fields if field not in record or record[field] in (None, "")]
    if missing:
        raise AdmissionError(f"{label} missing: {', '.join(missing)}")


@dataclass(frozen=True)
class AdmissionResult:
    outcome: str
    reason_codes: tuple[str, ...]
    receipt: dict[str, Any] | None


class BorderAdmissionController:
    """Admit exact trips or route ambiguity to secondary inspection."""

    def __init__(
        self,
        verify_authority: Callable[[dict[str, Any]], bool],
        verify_control: Callable[[dict[str, Any]], bool],
        human_is_authorized: Callable[[dict[str, Any]], bool],
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        *,
        verify_policy: Callable[[str, bytes, bytes], bool] | None = None,
        allow_unattested_policy: bool = False,
    ) -> None:
        # fix C1 (2026-12-16): a policy is accepted only with an operator signature
        # (DSSE, operator "policy" role) unless the caller explicitly opts out
        # (allow_unattested_policy=True, legacy/test only).
        self.verify_policy = verify_policy
        self.allow_unattested_policy = allow_unattested_policy
        self.verify_authority = verify_authority
        self.verify_control = verify_control
        self.human_is_authorized = human_is_authorized
        self.clock = clock
        self._admissions: dict[str, tuple[str, dict[str, Any]]] = {}

    def admit(
        self,
        declaration: dict[str, Any],
        authority: dict[str, Any],
        policy: dict[str, Any],
        control: dict[str, Any] | None = None,
        policy_attestation: dict[str, Any] | None = None,
    ) -> AdmissionResult:
        attempt_digest = document_digest({
            "declaration": declaration,
            "authority": authority,
            "policy": policy,
            "control": control,
        })
        nonce = declaration.get("nonce")
        # fix L2 (2026-12-16): a non-string or short nonce used to skip the replay check
        if not isinstance(nonce, str) or len(nonce) < 16:
            raise AdmissionError("declaration nonce must be a string of at least 16 characters")
        self._check_policy_attestation(policy, policy_attestation)
        if nonce in self._admissions:
            previous_digest, previous_receipt = self._admissions[nonce]
            if previous_digest != attempt_digest:
                raise AdmissionError("declaration nonce replay with substituted material")
            # fix L3 (2026-12-16): re-check the time windows before returning the cached admit
            now_c = self.clock()
            cached_action = self._validate_declaration(declaration, now_c)
            self._validate_authority(authority, declaration, cached_action, now_c)
            if control is not None and not now_c < _time(control.get("expires_at"), "control.expires_at"):
                raise AdmissionError("human control event is not currently active")
            return AdmissionResult("admit", (), previous_receipt)
        now = self.clock()
        action_digest = self._validate_declaration(declaration, now)
        self._validate_authority(authority, declaration, action_digest, now)
        route_allowed = self._route_allowed(policy, declaration)
        approval_required = bool(policy.get("requires_human_approval", False))

        if not route_allowed and control is None:
            return AdmissionResult("secondary", ("policy_no_exact_route",), None)
        if approval_required and control is None:
            return AdmissionResult("secondary", ("human_approval_required",), None)

        control_mode = "autonomous"
        control_digest = None
        if control is not None:
            control_mode = self._validate_control(
                control, declaration, action_digest, policy, now, route_allowed,
            )
            control_digest = document_digest(control)

        receipt = {
            "schema": "border-admission/v1",
            "admission_id": f"adm-{document_digest([declaration['request_id'], authority['receipt_id'], policy['policy_digest'], control_digest])[-32:]}",
            "request_id": declaration["request_id"],
            "subject_id": declaration["subject_id"],
            "principal_id": declaration["principal_id"],
            "delegation_id": declaration["delegation_id"],
            "action_digest": action_digest,
            "declaration_digest": document_digest(declaration),
            "authority_receipt_digest": document_digest(authority),
            "policy_digest": policy["policy_digest"],
            "control_event_digest": control_digest,
            "control_mode": control_mode,
            "decision": "admit",
            "issued_at": now.isoformat().replace("+00:00", "Z"),
            "expires_at": min(
                _time(declaration["expires_at"], "declaration.expires_at"),
                _time(authority["expires_at"], "authority.expires_at"),
            ).isoformat().replace("+00:00", "Z"),
            "nonce": declaration["nonce"],
        }
        self._admissions[declaration["nonce"]] = (attempt_digest, receipt)
        return AdmissionResult("admit", (), receipt)

    def _check_policy_attestation(self, policy: dict[str, Any],
                                  policy_attestation: dict[str, Any] | None) -> None:
        if self.allow_unattested_policy:
            return
        if self.verify_policy is None:
            raise AdmissionError(
                "policy is not operator-signed: no operator policy key configured (fix C1)")
        from .policy_attestation import verify_policy_attestation
        verify_policy_attestation(policy, policy_attestation, self.verify_policy)

    @staticmethod
    def _validate_declaration(declaration: dict[str, Any], now: datetime) -> str:
        _required(declaration, (
            "schema", "request_id", "subject_id", "principal_id", "delegation_id",
            "manifest_digest", "purpose", "action", "created_at", "not_before",
            "expires_at", "nonce", "audience",
        ), "declaration")
        if declaration["schema"] != "trip-declaration/v1":
            raise AdmissionError("unknown declaration schema")
        action = declaration["action"]
        if not isinstance(action, dict):
            raise AdmissionError("declaration.action must be an object")
        _required(action, ("type", "target", "payload_digest"), "declaration.action")
        starts = _time(declaration["not_before"], "declaration.not_before")
        expires = _time(declaration["expires_at"], "declaration.expires_at")
        created = _time(declaration["created_at"], "declaration.created_at")
        if created > now or not starts <= now < expires:
            raise AdmissionError("declaration is not currently active")
        return document_digest(action)

    def _validate_authority(
        self,
        authority: dict[str, Any],
        declaration: dict[str, Any],
        action_digest: str,
        now: datetime,
    ) -> None:
        _required(authority, (
            "receipt_id", "request_id", "subject_id", "principal_id", "delegation_id",
            "action_digest", "status", "decision", "not_before", "expires_at",
            "issued_at", "key_id", "signature",
        ), "authority")
        if not self.verify_authority(authority):
            raise AdmissionError("authority signature verification failed")
        expected = {
            "request_id": declaration["request_id"],
            "subject_id": declaration["subject_id"],
            "principal_id": declaration["principal_id"],
            "delegation_id": declaration["delegation_id"],
            "action_digest": action_digest,
        }
        for field, value in expected.items():
            if authority[field] != value:
                raise AdmissionError(f"authority {field} substitution")
        starts = _time(authority["not_before"], "authority.not_before")
        expires = _time(authority["expires_at"], "authority.expires_at")
        if authority["status"] != "active" or authority["decision"] != "allow" or not starts <= now < expires:
            raise AdmissionError("authority is inactive, denied, expired, or revoked")

    @staticmethod
    def _route_allowed(policy: dict[str, Any], declaration: dict[str, Any]) -> bool:
        _required(policy, (
            "policy_id", "policy_version", "policy_digest", "audience",
            "permitted_routes", "requires_human_approval", "override_permitted",
        ), "policy")
        if policy["policy_digest"] != policy_digest(policy):
            raise AdmissionError("runtime policy digest mismatch")
        if policy["audience"] != declaration["audience"]:
            return False
        action = declaration["action"]
        return any(
            route.get("action_type") == action["type"] and route.get("target") == action["target"]
            for route in policy["permitted_routes"]
            if isinstance(route, dict)
        )

    def _validate_control(
        self,
        control: dict[str, Any],
        declaration: dict[str, Any],
        action_digest: str,
        policy: dict[str, Any],
        now: datetime,
        route_allowed: bool,
    ) -> str:
        _required(control, (
            "schema", "event_id", "mode", "human_id", "role", "authority_ref",
            "subject_id", "request_id", "action_digest", "original_decision",
            "reason", "not_before", "expires_at", "nonce", "policy_version",
            "authentication_digest", "co_approvers", "signature",
        ), "control")
        if control["schema"] != "human-control/v1" or control["mode"] not in {
            "approval", "override", "manual_control",
        }:
            raise AdmissionError("invalid human control event")
        if not self.verify_control(control):
            raise AdmissionError("human control signature verification failed")
        if not self.human_is_authorized(control):
            raise AdmissionError("human lacks authority for this intervention")
        bindings = {
            "subject_id": declaration["subject_id"],
            "request_id": declaration["request_id"],
            "action_digest": action_digest,
            "policy_version": policy["policy_version"],
        }
        for field, value in bindings.items():
            if control[field] != value:
                raise AdmissionError(f"human control {field} substitution")
        starts = _time(control["not_before"], "control.not_before")
        expires = _time(control["expires_at"], "control.expires_at")
        if not starts <= now < expires:
            raise AdmissionError("human control event is not active")
        if not route_allowed:
            if control["mode"] != "override" or not policy["override_permitted"]:
                raise AdmissionError("policy route cannot be overridden by this event")
        if (
            policy["requires_human_approval"]
            and control["mode"] == "override"
            and not policy["override_permitted"]
        ):
            raise AdmissionError("approval requirement cannot be overridden by this event")
        return {
            "approval": "human_approved",
            "override": "human_overridden",
            "manual_control": "human_operated",
        }[control["mode"]]


def stamp_bindings(admission_receipt: dict[str, Any], decision_point: str) -> dict[str, Any]:
    """Bindings an entry witness must sign; raw declarations need not be copied."""

    _required(admission_receipt, (
        "admission_id", "declaration_digest", "authority_receipt_digest",
        "policy_digest", "action_digest", "expires_at",
    ), "admission receipt")
    if "control_event_digest" not in admission_receipt:
        raise AdmissionError("admission receipt missing: control_event_digest")
    if not decision_point:
        raise AdmissionError("decision_point is required")
    return {
        "admission_receipt_digest": document_digest(admission_receipt),
        "declaration_digest": admission_receipt["declaration_digest"],
        "authority_receipt_digest": admission_receipt["authority_receipt_digest"],
        "policy_digest": admission_receipt["policy_digest"],
        "action_digest": admission_receipt["action_digest"],
        "control_event_digest": admission_receipt["control_event_digest"],
        "decision_point": decision_point,
        "expires_at": admission_receipt["expires_at"],
    }


def verify_gate_context(
    bindings: dict[str, Any],
    admission_receipt: dict[str, Any],
    declaration: dict[str, Any],
    authority: dict[str, Any],
    policy: dict[str, Any],
    candidate_action: dict[str, Any],
    control: dict[str, Any] | None,
    verify_border_stamp: Callable[[dict[str, Any]], bool],
    authority_is_current: Callable[[dict[str, Any]], bool],
    now: datetime | None = None,
    *,
    policy_attestation: dict[str, Any] | None = None,
    verify_policy: Callable[[str, bytes, bytes], bool] | None = None,
    allow_unattested_policy: bool = False,
    single_use_store: Any = None,
    allow_reuse: bool = False,
) -> list[str]:
    """Fail closed when a downstream Gate no longer sees the admitted trip.

    Fix C1 (2026-12-16): the policy must carry an operator signature
    (policy_attestation, verified with verify_policy) unless allow_unattested_policy.
    Fix C2 (2026-12-16): after every check passes, the declaration nonce and the
    human-control nonce are consumed atomically in single_use_store
    (consume_all); a second use is refused. allow_reuse=True restores the old
    behaviour (legacy/test only). Returns the single-use keys consumed.
    """

    if not verify_border_stamp(bindings):
        raise AdmissionError("Border stamp signature verification failed")
    expected = stamp_bindings(admission_receipt, bindings.get("decision_point", ""))
    if bindings != expected:
        raise AdmissionError("Border stamp binding mismatch")
    if admission_receipt.get("decision") != "admit":
        raise AdmissionError("Gate received a non-admission receipt")
    current = now or datetime.now(timezone.utc)
    if current >= _time(admission_receipt["expires_at"], "admission.expires_at"):
        raise AdmissionError("admission expired before Gate decision")
    if not authority_is_current(authority):
        raise AdmissionError("authority revoked or stale at Gate decision")

    checks = {
        "declaration_digest": document_digest(declaration),
        "authority_receipt_digest": document_digest(authority),
        "policy_digest": policy_digest(policy),
        "action_digest": document_digest(candidate_action),
        "control_event_digest": document_digest(control) if control is not None else None,
    }
    for field, value in checks.items():
        if admission_receipt.get(field) != value:
            raise AdmissionError(f"Gate {field} mismatch")
    if candidate_action != declaration.get("action"):
        raise AdmissionError("Gate candidate action differs from declaration")
    if not allow_unattested_policy:
        if verify_policy is None:
            raise AdmissionError(
                "policy is not operator-signed: no operator policy key configured (fix C1)")
        from .policy_attestation import verify_policy_attestation
        verify_policy_attestation(policy, policy_attestation, verify_policy)
    if allow_reuse:
        return []
    from .single_use import single_use_keys
    keys = single_use_keys(declaration, control)
    if single_use_store is None:
        raise AdmissionError("single-use store required at Gate (fix C2)")
    try:
        first, used = single_use_store.consume_all(keys, admission_receipt.get("admission_id", ""))
    except Exception as exc:
        raise AdmissionError("single-use store unavailable") from exc
    if not first:
        raise AdmissionError(f"approval already used (single-use): {used}")
    return keys
