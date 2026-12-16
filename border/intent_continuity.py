"""Mandate continuity across delegation and protocol translation.

v0.1 (legacy): one shared delegation key signs every hop. Refused by default;
pass allow_legacy=True (compat vectors only).

v0.2 (default, fix H3, 2026-12-16): the root Mandate binds the first actor's own
Ed25519 public key; each hop is signed by the delegating actor's OWN key and
binds the next actor's key. Actor keys must be distinct and must not be
deployment role keys. The presenting agent signs a fresh proof of possession
(agent-pop/v0.1) bound to the mandate, chain, effect and audience.

Border emits one receipt for the exact final effect; a Gate must still verify,
recheck currency (including hops, actors and keys), consume the use key, and
bind the receipt to the effect immediately before execution. The receipt schema
is unchanged (border-intent-continuity/v0.1).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from datetime import datetime, timezone, timedelta
from typing import Any, Callable, Iterable, Mapping, Sequence

from .admission import AdmissionError, document_digest
from .dsse import (
    STATEMENT_TYPE, ed25519_signer, ed25519_verifier, sign_envelope, verify_envelope,
)
from .signing import sign_document, verify_document


class IntentContinuityError(ValueError):
    """Authority continuity failed closed."""


Verify = Callable[[dict[str, Any]], bool]
IsCurrent = Callable[[str], bool]

SCOPE_FIELDS = frozenset({
    "actions", "destinations", "methods", "resources", "body_digests",
    "payment_networks", "payment_assets", "payment_recipients",
    "max_payment_amount_minor",
})
MANDATE_FIELDS = frozenset({
    "schema", "mandate_id", "owner_id", "actor_id", "actor_key_thumbprint",
    "machine_id", "task_id", "audience", "scope", "not_before", "expires_at",
    "issued_at", "nonce", "key_id", "signature",
})
MANDATE_V2_FIELDS = MANDATE_FIELDS | frozenset({"actor_pub"})
HOP_FIELDS = frozenset({
    "schema", "hop_id", "from_actor_id", "from_actor_key_thumbprint",
    "to_actor_id", "to_actor_key_thumbprint", "to_machine_id", "task_id",
    "audience", "parent_digest", "protocol_in", "protocol_out", "scope",
    "not_before", "expires_at", "issued_at", "nonce", "key_id", "signature",
})
HOP_V2_FIELDS = HOP_FIELDS | frozenset({"from_actor_pub", "to_actor_pub"})
EFFECT_FIELDS = frozenset({
    "task_id", "actor_id", "actor_key_thumbprint", "machine_id", "action",
    "destination", "method", "resource", "body_digest", "payment",
})
PAYMENT_FIELDS = frozenset({"network", "asset", "recipient", "amount_minor"})
RECEIPT_FIELDS = frozenset({
    "schema", "verification", "mandate_id", "mandate_digest", "chain_digest",
    "owner_id", "task_id", "final_actor_id", "final_actor_key_thumbprint",
    "final_machine_id", "audience", "final_effect_digest", "issued_at",
    "expires_at", "nonce",
})
POP_FIELDS = frozenset({
    "schema", "mandate_id", "chain_digest", "effect_digest", "audience",
    "nonce", "issued_at",
})
MANDATE_V2 = "mandate/v0.2"
HOP_V2 = "mandate-delegation/v0.2"
INTENT_CONTINUITY_PREDICATE_TYPE = (
    "https://minority-prophet.dev/border-intent-continuity/v0.1"
)
AGENT_POP_PREDICATE_TYPE = "https://minority-prophet.dev/agent-pop/v0.1"
_BAD_PUB = "actor public key is not a canonical base64 32-byte Ed25519 key"


def _time(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise IntentContinuityError(f"{field} must be an RFC 3339 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IntentContinuityError(f"invalid {field}") from exc
    if parsed.tzinfo is None:
        raise IntentContinuityError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _validate_scope(scope: Any, label: str) -> dict[str, Any]:
    if not isinstance(scope, dict) or set(scope) != SCOPE_FIELDS:
        raise IntentContinuityError(f"{label} has unknown or missing fields")
    normalized: dict[str, Any] = {}
    for field in SCOPE_FIELDS - {"max_payment_amount_minor"}:
        values = scope[field]
        if (not isinstance(values, list) or not values
                or any(not isinstance(v, str) or not v for v in values)
                or len(values) != len(set(values))):
            raise IntentContinuityError(f"{label}.{field} must be unique strings")
        normalized[field] = tuple(values)
    amount = scope["max_payment_amount_minor"]
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        raise IntentContinuityError(f"{label}.max_payment_amount_minor must be nonnegative")
    normalized["max_payment_amount_minor"] = amount
    return normalized


def _assert_narrower(parent: dict[str, Any], child: dict[str, Any]) -> None:
    for field in SCOPE_FIELDS - {"max_payment_amount_minor"}:
        if not set(child[field]).issubset(parent[field]):
            raise IntentContinuityError(f"authority amplification in {field}")
    if child["max_payment_amount_minor"] > parent["max_payment_amount_minor"]:
        raise IntentContinuityError("authority amplification in payment amount")


def _effect_within(scope: dict[str, Any], effect: dict[str, Any]) -> None:
    if not isinstance(effect, dict) or set(effect) != EFFECT_FIELDS:
        raise IntentContinuityError("final effect has unknown or missing fields")
    payment = effect["payment"]
    if not isinstance(payment, dict) or set(payment) != PAYMENT_FIELDS:
        raise IntentContinuityError("final payment has unknown or missing fields")
    bindings = {
        "action": "actions", "destination": "destinations", "method": "methods",
        "resource": "resources", "body_digest": "body_digests",
    }
    for effect_field, scope_field in bindings.items():
        if effect[effect_field] not in scope[scope_field]:
            raise IntentContinuityError(f"final {effect_field} substituted")
    for effect_field, scope_field in (
        ("network", "payment_networks"), ("asset", "payment_assets"),
        ("recipient", "payment_recipients"),
    ):
        if payment[effect_field] not in scope[scope_field]:
            raise IntentContinuityError(f"final payment {effect_field} substituted")
    amount = payment["amount_minor"]
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        raise IntentContinuityError("final payment amount is invalid")
    if amount > scope["max_payment_amount_minor"]:
        raise IntentContinuityError("final payment amount exceeds mandate")


def actor_pub_raw(pub: Any) -> bytes:
    """Canonical base64 32-byte Ed25519 public key, or raise."""
    if not isinstance(pub, str):
        raise IntentContinuityError(_BAD_PUB)
    try:
        raw = base64.b64decode(pub, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IntentContinuityError(_BAD_PUB) from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != pub:
        raise IntentContinuityError(_BAD_PUB)
    return raw


def actor_thumbprint(pub: str) -> str:
    return "ed25519:" + hashlib.sha256(actor_pub_raw(pub)).hexdigest()


def sign_as_actor(doc: Mapping[str, Any], private_key, actor_pub: str) -> dict[str, Any]:
    """Sign a hop with the delegating actor's own key (key_id = its thumbprint)."""
    return sign_document(doc, actor_thumbprint(actor_pub), private_key)


def verify_actor_signed(doc: Mapping[str, Any], pub: str) -> bool:
    try:
        kid = actor_thumbprint(pub)
        if not isinstance(doc, dict) or doc.get("key_id") != kid:
            return False
        return verify_document(doc, {kid: actor_pub_raw(pub)})[0]
    except (IntentContinuityError, AdmissionError, ValueError, TypeError):
        return False


def chain_actor_keys(mandate: Mapping[str, Any],
                     delegations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    pubs = [mandate.get("actor_pub")] + [h.get("to_actor_pub") for h in delegations]
    return {"pubs": pubs, "leaf_pub": pubs[-1] if pubs else None}


def ed25519_key_pair_from_seed(seed32: bytes):
    """Return (private_key, pub_b64) for tests and demos."""
    from .signing import generate_private_key, public_key_bytes
    priv = generate_private_key(seed32)
    return priv, base64.b64encode(public_key_bytes(priv)).decode("ascii")


def agent_pop_statement(p: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": "agent-pop:" + str(p.get("mandate_id") or ""),
            "digest": {"sha256": document_digest(dict(p)).removeprefix("sha256:")},
        }],
        "predicateType": AGENT_POP_PREDICATE_TYPE,
        "predicate": dict(p),
    }


def sign_agent_pop(binding: Mapping[str, Any], private_key, actor_pub: str) -> dict[str, Any]:
    p = {
        "schema": "agent-pop/v0.1",
        "mandate_id": binding["mandate_id"],
        "chain_digest": binding["chain_digest"],
        "effect_digest": binding["effect_digest"],
        "audience": binding["audience"],
        "nonce": binding["nonce"],
        "issued_at": binding["issued_at"],
    }
    return sign_envelope(agent_pop_statement(p), actor_thumbprint(actor_pub),
                         ed25519_signer(private_key))


def verify_agent_pop(
    envelope: Any, *, actor_pub: str, expect: Mapping[str, Any],
    now: datetime | None = None, max_age: timedelta = timedelta(seconds=60),
    max_skew: timedelta = timedelta(seconds=5),
) -> dict[str, Any]:
    """Verify PoP against the leaf key and binding. Raises IntentContinuityError."""
    if not isinstance(envelope, dict):
        raise IntentContinuityError("agent proof of possession missing")
    try:
        raw = actor_pub_raw(actor_pub)
        kid = actor_thumbprint(actor_pub)
    except IntentContinuityError as exc:
        raise IntentContinuityError("presenting agent has no bound public key") from exc
    try:
        st = verify_envelope(envelope, ed25519_verifier({kid: raw}),
                             expected_predicate_type=AGENT_POP_PREDICATE_TYPE)
    except Exception as exc:
        raise IntentContinuityError(
            "agent proof of possession is not signed by the presenting agent's "
            f"bound key ({exc})") from exc
    p = st.get("predicate")
    if not isinstance(p, dict) or set(p) != POP_FIELDS or p.get("schema") != "agent-pop/v0.1":
        raise IntentContinuityError("agent proof of possession has unknown or missing fields")
    if st != agent_pop_statement(p):
        raise IntentContinuityError(
            "agent proof of possession statement does not match its predicate")
    for field in ("mandate_id", "chain_digest", "effect_digest", "audience"):
        if p.get(field) != expect.get(field):
            raise IntentContinuityError(
                "agent proof of possession is bound to a different " + field.replace("_", " "))
    nonce = p.get("nonce")
    if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128):
        raise IntentContinuityError("agent proof of possession nonce is invalid")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    issued = _time(p["issued_at"], "pop.issued_at")
    if issued > current + max_skew:
        raise IntentContinuityError("agent proof of possession is dated in the future")
    if current - issued > max_age:
        raise IntentContinuityError(
            f"agent proof of possession is stale (older than {int(max_age.total_seconds())} s)")
    return p


def prove_intent_continuity(
    mandate: dict[str, Any],
    delegations: list[dict[str, Any]],
    final_effect: dict[str, Any],
    *,
    verify_mandate: Verify,
    verify_delegation: Verify,
    mandate_is_current: IsCurrent,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    allow_legacy: bool = False,
    forbidden_keys: Iterable[str] = (),
) -> dict[str, Any]:
    """Prove monotonic narrowing and bind it to one exact final effect."""

    now = clock().astimezone(timezone.utc)
    v2 = isinstance(mandate, dict) and mandate.get("schema") == MANDATE_V2
    if not v2 and not allow_legacy:
        if isinstance(mandate, dict) and mandate.get("schema") == "mandate/v0.1":
            raise IntentContinuityError(
                "legacy mandate/v0.1 chain (one shared delegation key) refused: "
                "per-actor mandate/v0.2 required")
        raise IntentContinuityError("Mandate has unknown schema")
    expected_fields = MANDATE_V2_FIELDS if v2 else MANDATE_FIELDS
    if not isinstance(mandate, dict) or set(mandate) != expected_fields:
        raise IntentContinuityError("Mandate has unknown or missing fields")
    if (not v2 and mandate["schema"] != "mandate/v0.1") or not verify_mandate(mandate):
        raise IntentContinuityError("Mandate verification failed")

    forbidden = set(forbidden_keys)
    chain_pubs: set[str] = set()

    def take_key(pub: str, label: str) -> None:
        if pub in forbidden:
            raise IntentContinuityError(
                f"{label} is a shared deployment role key, not an actor's own key")
        if pub in chain_pubs:
            raise IntentContinuityError(
                f"{label} reuses a key already in the chain (actor keys must be distinct)")
        chain_pubs.add(pub)

    actor_pub: str | None = None
    if v2:
        if mandate["actor_key_thumbprint"] != actor_thumbprint(mandate["actor_pub"]):
            raise IntentContinuityError(
                "Mandate actor_key_thumbprint does not match actor_pub")
        take_key(mandate["actor_pub"], "Mandate actor_pub")
        actor_pub = mandate["actor_pub"]

    if not mandate_is_current(mandate["mandate_id"]):
        raise IntentContinuityError("Mandate is revoked or indeterminate")
    root_start = _time(mandate["not_before"], "mandate.not_before")
    root_expiry = _time(mandate["expires_at"], "mandate.expires_at")
    issued = _time(mandate["issued_at"], "mandate.issued_at")
    if not issued <= root_start <= now < root_expiry:
        raise IntentContinuityError("Mandate is not currently active")
    root_nonce = mandate["nonce"]
    if not isinstance(root_nonce, str) or len(root_nonce) < 16:
        raise IntentContinuityError("Mandate nonce is invalid")

    scope = _validate_scope(mandate["scope"], "mandate.scope")
    mandate_digest = document_digest(mandate)
    parent_digest = mandate_digest
    actor = mandate["actor_id"]
    actor_key = mandate["actor_key_thumbprint"]
    machine = mandate["machine_id"]
    effective_expiry = root_expiry
    seen_nonces = {root_nonce}
    hop_digests: list[str] = []

    if not delegations:
        raise IntentContinuityError("at least one delegation crossing is required")
    for index, hop in enumerate(delegations):
        label = f"delegation[{index}]"
        if v2:
            if (not isinstance(hop, dict) or set(hop) != HOP_V2_FIELDS
                    or hop.get("schema") != HOP_V2):
                raise IntentContinuityError(
                    f"{label} must be a per-actor mandate-delegation/v0.2 hop with known fields")
            if hop["from_actor_pub"] != actor_pub:
                raise IntentContinuityError(
                    f"{label} from_actor_pub is not the delegating actor's bound key")
            if not verify_actor_signed(hop, actor_pub):  # type: ignore[arg-type]
                raise IntentContinuityError(
                    f"{label} is not signed by the delegating actor's own key")
            if hop["to_actor_key_thumbprint"] != actor_thumbprint(hop["to_actor_pub"]):
                raise IntentContinuityError(
                    f"{label} to_actor_key_thumbprint does not match to_actor_pub")
            take_key(hop["to_actor_pub"], f"{label} to_actor_pub")
        else:
            if not isinstance(hop, dict) or set(hop) != HOP_FIELDS:
                raise IntentContinuityError(f"{label} has unknown or missing fields")
            if hop["schema"] != "mandate-delegation/v0.1" or not verify_delegation(hop):
                raise IntentContinuityError(f"{label} verification failed")
        if hop["parent_digest"] != parent_digest:
            raise IntentContinuityError(f"{label} parent substitution")
        if hop["from_actor_id"] != actor or hop["from_actor_key_thumbprint"] != actor_key:
            raise IntentContinuityError(f"{label} caller substitution")
        if hop["task_id"] != mandate["task_id"]:
            raise IntentContinuityError(f"{label} task/context substitution")
        if hop["audience"] != mandate["audience"]:
            raise IntentContinuityError(f"{label} audience substitution")
        starts = _time(hop["not_before"], f"{label}.not_before")
        expires = _time(hop["expires_at"], f"{label}.expires_at")
        hop_issued = _time(hop["issued_at"], f"{label}.issued_at")
        if not root_start <= hop_issued <= starts <= now < expires <= effective_expiry:
            raise IntentContinuityError(f"{label} time window is not a narrowing")
        nonce = hop["nonce"]
        if not isinstance(nonce, str) or len(nonce) < 16 or nonce in seen_nonces:
            raise IntentContinuityError(f"{label} nonce is invalid or replayed")
        seen_nonces.add(nonce)
        narrowed = _validate_scope(hop["scope"], f"{label}.scope")
        _assert_narrower(scope, narrowed)
        scope, effective_expiry = narrowed, expires
        actor, actor_key, machine = (
            hop["to_actor_id"], hop["to_actor_key_thumbprint"], hop["to_machine_id"])
        if v2:
            actor_pub = hop["to_actor_pub"]
        parent_digest = document_digest(hop)
        hop_digests.append(parent_digest)

    if final_effect.get("task_id") != mandate["task_id"]:
        raise IntentContinuityError("final task/context substituted")
    if final_effect.get("actor_id") != actor:
        raise IntentContinuityError("final caller substituted")
    if final_effect.get("actor_key_thumbprint") != actor_key:
        raise IntentContinuityError("final actor key substituted")
    if final_effect.get("machine_id") != machine:
        raise IntentContinuityError("final machine substituted")
    _effect_within(scope, final_effect)

    chain_digest = document_digest([mandate_digest] + hop_digests)
    return {
        "schema": "border-intent-continuity/v0.1",
        "verification": "verified",
        "mandate_id": mandate["mandate_id"],
        "mandate_digest": mandate_digest,
        "chain_digest": chain_digest,
        "owner_id": mandate["owner_id"],
        "task_id": mandate["task_id"],
        "final_actor_id": actor,
        "final_actor_key_thumbprint": actor_key,
        "final_machine_id": machine,
        "audience": mandate["audience"],
        "final_effect_digest": document_digest(final_effect),
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": effective_expiry.isoformat().replace("+00:00", "Z"),
        "nonce": root_nonce,
    }


def chain_revocation_keys(mandate: Mapping[str, Any],
                          delegations: Sequence[Mapping[str, Any]]) -> list[str]:
    """Revocation ids a Gate must check atomically (H4, plus key:<thumbprint> for v0.2)."""
    keys = [f"mandate:{mandate['mandate_id']}"]
    actors: list[str] = [mandate.get("actor_id")]
    for hop in delegations:
        keys.append(f"hop:{hop['hop_id']}")
        keys.append(f"delegation:{hop['hop_id']}")
        actors += [hop.get("from_actor_id"), hop.get("to_actor_id")]
    seen: set[str] = set()
    for actor in actors:
        if isinstance(actor, str) and actor and actor not in seen:
            seen.add(actor)
            keys.append(f"actor:{actor}")
    if mandate.get("schema") == MANDATE_V2:
        for pub in chain_actor_keys(mandate, delegations)["pubs"]:
            if isinstance(pub, str):
                keys.append(f"key:{actor_thumbprint(pub)}")
    return keys


def verify_agent_chain_for_gate(
    receipt: Mapping[str, Any], mandate: Mapping[str, Any],
    delegations: Sequence[Mapping[str, Any]], effect: Mapping[str, Any], pop: Any, *,
    now: datetime | None = None, max_pop_age: timedelta = timedelta(seconds=60),
) -> dict[str, Any]:
    """Gate-side H3/H4 check: the chain reproduces the Border-signed receipt
    (mandate_digest, chain_digest), the leaf key is the receipt's final key, and
    the PoP is fresh and bound. Returns {pop_nonce, revocation_keys, leaf_key_thumbprint}.
    """
    if document_digest(dict(mandate)) != receipt.get("mandate_digest"):
        raise IntentContinuityError("Gate: mandate does not match the receipt")
    digests = [document_digest(dict(mandate))] + [document_digest(dict(h)) for h in delegations]
    if document_digest(digests) != receipt.get("chain_digest"):
        raise IntentContinuityError("Gate: delegation chain does not match the receipt")
    result: dict[str, Any] = {
        "revocation_keys": chain_revocation_keys(mandate, delegations),
        "pop_nonce": None, "leaf_key_thumbprint": None,
    }
    if mandate.get("schema") == MANDATE_V2:
        leaf = chain_actor_keys(mandate, delegations)["leaf_pub"]
        thumb = actor_thumbprint(leaf)
        if thumb != receipt.get("final_actor_key_thumbprint"):
            raise IntentContinuityError("leaf agent key differs from the receipt")
        p = verify_agent_pop(pop, actor_pub=leaf, expect={
            "mandate_id": receipt.get("mandate_id"), "chain_digest": receipt.get("chain_digest"),
            "effect_digest": document_digest(dict(effect)), "audience": receipt.get("audience"),
        }, now=now, max_age=max_pop_age)
        result["pop_nonce"] = p["nonce"]
        result["leaf_key_thumbprint"] = thumb
    return result


def intent_continuity_statement(receipt: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(receipt, dict) or set(receipt) != RECEIPT_FIELDS:
        raise IntentContinuityError("continuity receipt has unknown or missing fields")
    if receipt.get("schema") != "border-intent-continuity/v0.1":
        raise IntentContinuityError("unsupported continuity receipt schema")
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": receipt["mandate_id"],
            "digest": {"sha256": document_digest(receipt).removeprefix("sha256:")},
        }],
        "predicateType": INTENT_CONTINUITY_PREDICATE_TYPE,
        "predicate": {"receipt": receipt},
    }


def stamp_intent_continuity(receipt: dict[str, Any], key_id: str,
                            sign: Callable[[bytes], bytes]) -> dict[str, Any]:
    return sign_envelope(intent_continuity_statement(receipt), key_id, sign)


def verify_intent_continuity_stamp(
    receipt: dict[str, Any], envelope: dict[str, Any],
    verify: Callable[[str, bytes, bytes], bool],
) -> bool:
    try:
        statement = verify_envelope(
            envelope, verify, expected_predicate_type=INTENT_CONTINUITY_PREDICATE_TYPE)
    except Exception:
        return False
    return statement == intent_continuity_statement(receipt)


def verify_agent_chain_for_action(
    chain: Any, declaration: Mapping[str, Any], *, verify_root: Verify,
    forbidden_keys: Iterable[str] = (), now: datetime | None = None,
    max_pop_age: timedelta = timedelta(seconds=60),
) -> dict[str, Any]:
    """Human-approval path (fix H3): the declared agent (subject_id) must be the
    leaf of a per-actor chain rooted in the principal's authority key, whose
    effect is exactly the declared action, and must prove possession of its key.
    chain = {mandate, delegations, effect, pop}. Port of JS verifyAgentChainForAction.
    """
    def G(m: str) -> AdmissionError:
        return AdmissionError("agent chain rejected: " + m)
    if (not isinstance(chain, Mapping) or not isinstance(chain.get("mandate"), dict)
            or not isinstance(chain.get("delegations"), list) or not chain["delegations"]
            or not isinstance(chain.get("effect"), dict)):
        raise G("mandate, delegations and effect are required")
    if len(chain["delegations"]) > 16:
        raise G("more than 16 hops")
    d = declaration if isinstance(declaration, Mapping) else {}
    a = d.get("action") if isinstance(d.get("action"), Mapping) else {}
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    m, hops, e = chain["mandate"], chain["delegations"], chain["effect"]
    try:
        receipt = prove_intent_continuity(
            m, hops, e, verify_mandate=verify_root, verify_delegation=lambda _: False,
            mandate_is_current=lambda _: True, clock=lambda: current,
            forbidden_keys=forbidden_keys)
    except (IntentContinuityError, AdmissionError, KeyError, TypeError) as exc:
        raise G(str(exc)) from exc
    if m.get("owner_id") != d.get("principal_id"):
        raise G("mandate owner is not the declared principal")
    if m.get("audience") != d.get("audience"):
        raise G("mandate audience is not the declared audience")
    if m.get("task_id") != "task:" + str(d.get("request_id")):
        raise G("mandate task is not this request")
    if receipt["final_actor_id"] != d.get("subject_id"):
        raise G("the presenting agent is not the declared subject")
    if (e.get("action") != a.get("type") or e.get("destination") != a.get("target")
            or e.get("body_digest") != a.get("payload_digest")
            or e.get("resource") != "request:" + str(d.get("request_id"))):
        raise G("chain effect is not the declared action")
    keys = chain_actor_keys(m, hops)
    try:
        pop = verify_agent_pop(chain.get("pop"), actor_pub=keys["leaf_pub"], expect={
            "mandate_id": receipt["mandate_id"], "chain_digest": receipt["chain_digest"],
            "effect_digest": receipt["final_effect_digest"], "audience": d.get("audience"),
        }, now=current, max_age=max_pop_age)
    except IntentContinuityError as exc:
        raise G(str(exc)) from exc
    thumbs = [actor_thumbprint(p) for p in keys["pubs"]]
    return {
        "receipt": receipt, "pop": pop, "leaf_key_thumbprint": thumbs[-1],
        "pop_digest": document_digest(chain["pop"]),
        "revocation_keys": chain_revocation_keys(m, hops),
    }

