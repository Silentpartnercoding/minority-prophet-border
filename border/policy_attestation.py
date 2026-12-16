"""Operator-signed policy attestation (fix C1, ported 2026-12-16).

A runtime policy is accepted only with a DSSE statement over the exact policy,
signed by a key in the operator "policy" role of the verifier's trusted keys.
A caller- or agent-written policy without that signature is refused.
Byte-compatible with the JS Worker (src/core.mjs signPolicy / verifyPolicyAttestation).
"""

from __future__ import annotations

from typing import Any, Callable, Mapping

from .admission import AdmissionError, policy_digest
from .dsse import STATEMENT_TYPE, sign_envelope, verify_envelope

POLICY_PREDICATE_TYPE = "https://minority-prophet.dev/operator-policy/v0.1"


def policy_statement(policy: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(policy, Mapping):
        raise AdmissionError("policy missing")
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": str(policy.get("policy_id") if policy.get("policy_id") is not None else ""),
            "digest": {"sha256": policy_digest(dict(policy)).removeprefix("sha256:")},
        }],
        "predicateType": POLICY_PREDICATE_TYPE,
        "predicate": {"schema": "operator-policy/v0.1", "policy": dict(policy)},
    }


def sign_policy(policy: Mapping[str, Any], key_id: str,
                sign: Callable[[bytes], bytes]) -> dict[str, Any]:
    if not isinstance(policy, Mapping) or policy.get("policy_digest") != policy_digest(dict(policy)):
        raise AdmissionError("policy_digest does not match the policy")
    return sign_envelope(policy_statement(policy), key_id, sign)


def verify_policy_attestation(policy: Mapping[str, Any], envelope: Any,
                              verify: Callable[[str, bytes, bytes], bool]) -> None:
    """Raise AdmissionError unless envelope is an operator signature over exactly this policy."""
    if not isinstance(envelope, Mapping):
        raise AdmissionError("policy is not operator-signed: policy_attestation missing")
    try:
        statement = verify_envelope(dict(envelope), verify,
                                    expected_predicate_type=POLICY_PREDICATE_TYPE)
    except AdmissionError as exc:
        raise AdmissionError(f"policy attestation rejected: {exc}") from exc
    if statement != policy_statement(policy):
        raise AdmissionError("policy attestation does not match the supplied policy")
