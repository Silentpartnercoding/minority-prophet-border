"""Verdict layer for the underwriting checker (fixes H2, H5, H3 UW-07; ported 2026-12-16).

The ten-question payload and its evidence_digest (border.underwriting.assess)
are unchanged. This module adds what a cleared action also needs, matching the
JS checker (minority-prophet-deploy demo/underwriting.mjs + checker-cli.mjs):

- H2: Gate's signed decision record (gate_record, DSSE, Gate key from
  --gate-keys) must be PROCEED for this exact admission and action, the policy
  must be operator-signed (policy_attestation, operator "policy" key), the
  bundle seal (authority key) must cover every field, and the payment record
  must match what Gate cleared.
- H5: for a human-approved admission, the approver's own device signature on
  human_decision is verified against approver.owner_pub (optionally pinned with
  --owner-pub) and bound to the session, request and action.
- H3: UW-07 is answered only when the per-actor delegation chain and the agent's
  proof of possession verify as of Gate's decision, and Gate's signed decision
  names that chain and PoP.

Exit status: 0 CLEARED, 1 EVIDENCE REFUSED, 2 unreadable input, 3 ACTION NOT CLEARED.
The demo bundle format is mp-demo-evidence-bundle/v0.1. Honest limit: owner_pub
comes from the bundle unless pinned; in the demo the server generates the
orchestrator and agent keys in process.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .admission import AdmissionError, document_digest
from .dsse import PAYLOAD_TYPE, ed25519_verifier, verify_envelope
from .intent_continuity import verify_agent_chain_for_action
from .policy_attestation import verify_policy_attestation
from .signing import TrustedKeys, document_verifier
from .underwriting import assess

GATE_PASS_PREDICATE = "https://minority-prophet.dev/gate-pass/v0.1"
GATE_REFUSAL_PREDICATE = "https://minority-prophet.dev/gate-refusal/v0.1"
BUNDLE_SCHEMA = "mp-demo-evidence-bundle/v0.1"
BUNDLE_SEAL_PREDICATE = "https://minority-prophet.dev/evidence-bundle-seal/v0.1"
HUMAN_DECISION_PREDICATE = "https://minority-prophet.dev/human-decision/v0.1"
APPROVAL_RULES_PREDICATE = "https://minority-prophet.dev/approval-rules/v0.1"
EXIT_CLEARED, EXIT_REFUSED, EXIT_UNREADABLE, EXIT_NOT_CLEARED = 0, 1, 2, 3
LABELS = {0: "CLEARED", 1: "EVIDENCE REFUSED", 3: "ACTION NOT CLEARED"}


def _is_map(v: Any) -> bool:
    return isinstance(v, dict)


def _get(o: Any, k: str) -> Any:
    return o.get(k) if isinstance(o, dict) else None


def _json(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _parse_time(v: Any) -> datetime | None:
    if not isinstance(v, str):
        return None
    try:
        t = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone(timezone.utc) if t.tzinfo else None


def _digest_or_none(v: Any) -> str | None:
    try:
        return document_digest(v)
    except Exception:
        return None


def check_gate_record(bundle: Mapping[str, Any], gate_keys: Mapping[str, bytes] | None) -> dict[str, Any]:
    env = bundle.get("gate_record")
    if not env:
        return {"present": False, "verified": False, "note": "no Gate record in this bundle"}
    if not gate_keys:
        return {"present": True, "verified": False, "note": "no Gate public key supplied (pass --gate-keys)"}
    ptype = None
    if env.get("payloadType") == PAYLOAD_TYPE:
        try:
            ptype = json.loads(base64.b64decode(env["payload"], validate=True)).get("predicateType")
        except Exception:
            ptype = None
    expected = GATE_REFUSAL_PREDICATE if ptype == GATE_REFUSAL_PREDICATE else GATE_PASS_PREDICATE
    try:
        st = verify_envelope(dict(env), ed25519_verifier(dict(gate_keys)), expected_predicate_type=expected)
    except Exception as exc:
        return {"present": True, "verified": False, "note": f"Gate record signature: {exc}"}
    g = st.get("predicate") if _is_map(st.get("predicate")) else {}
    receipt = bundle.get("admission_receipt")
    rd = _digest_or_none(receipt)
    rd = rd[7:] if rd else None
    subj = (st.get("subject") or [{}])[0] if isinstance(st.get("subject"), list) else {}
    bound = rd is not None and _get(_get(subj, "digest"), "sha256") == rd and g.get("admission_id") == _get(receipt, "admission_id")
    return {
        "present": True, "verified": bound, "bound_to_admission": bound,
        "decision": g.get("decision"), "reason": g.get("reason"),
        "decided_at": g.get("decided_at") or g.get("issued_at"),
        "revocation_checked": g.get("revocation_checked") or [],
        "action_digest": g.get("action_digest"), "nonce": g.get("nonce"),
        "executed": g.get("executed"), "agent_chain": g.get("agent_chain"),
        "note": "" if bound else "Gate record is not bound to this admission receipt",
    }


def check_policy_attestation(bundle: Mapping[str, Any], policy_keys: Mapping[str, bytes] | None) -> dict[str, Any]:
    if not bundle.get("policy_attestation"):
        return {"ok": False, "note": "policy is not operator-signed (no policy_attestation in the bundle)"}
    try:
        verify_policy_attestation(bundle.get("policy") or {}, bundle["policy_attestation"],
                                  ed25519_verifier(dict(policy_keys or {})))
        return {"ok": True, "note": ""}
    except Exception as exc:
        return {"ok": False, "note": str(exc)}


def _pay_action(p: Mapping[str, Any]) -> dict[str, Any]:
    material = {k: p[k] for k in ("payee", "amount_minor", "currency", "memo") if k in p}
    return {"type": "payment.release", "target": "payee:" + str(p["payee"]),
            "payload_digest": document_digest(material)}


def check_execution(bundle: Mapping[str, Any], g: Mapping[str, Any]) -> dict[str, Any]:
    fail: list[str] = []
    if not g.get("present"):
        fail.append("no Gate decision record: cannot show Gate cleared this action")
    elif not g.get("verified"):
        fail.append("Gate record not verified: " + str(g.get("note")))
    else:
        if g.get("decision") != "proceed":
            fail.append("Gate refused this action" + (": " + str(g["reason"]) if g.get("reason") else ""))
        if _digest_or_none(_get(bundle.get("declaration"), "action")) != g.get("action_digest"):
            fail.append("Gate's action differs from the declared action")
    pay = bundle.get("payment")
    if _is_map(pay) and pay.get("status") == "released":
        if not g.get("verified") or g.get("decision") != "proceed":
            fail.append("a payment record says released, but there is no verified Gate PROCEED for it")
        else:
            if pay.get("admission_id") != _get(bundle.get("admission_receipt"), "admission_id"):
                fail.append("payment record is for a different admission")
            if g.get("nonce") and pay.get("gate_pass_nonce") != g.get("nonce"):
                fail.append("payment record used a different Gate pass")
            try:
                if document_digest(_pay_action(pay)) != g.get("action_digest"):
                    fail.append("payment executed differs from the action Gate cleared (payee/amount/currency/memo)")
            except Exception:
                fail.append("payment record unreadable")
    return {"ok": not fail, "failures": fail}


def check_bundle_seal(bundle: Mapping[str, Any], authority_keys: Mapping[str, bytes] | None) -> dict[str, Any]:
    env = bundle.get("bundle_seal")
    if not env:
        return {"present": False, "ok": False, "note": "bundle has no bundle_seal: fields outside the signed records (schema, human_decision, payment record, outcome) are not vouched for"}
    if not authority_keys:
        return {"present": True, "ok": False, "note": "bundle_seal not checked: no authority public key supplied (pass --trusted-keys)"}
    try:
        st = verify_envelope(dict(env), ed25519_verifier(dict(authority_keys)), expected_predicate_type=BUNDLE_SEAL_PREDICATE)
    except Exception as exc:
        return {"present": True, "ok": False, "note": f"bundle_seal signature: {exc}"}
    rest = {k: v for k, v in bundle.items() if k != "bundle_seal"}
    digest = document_digest(rest)
    subj = (st.get("subject") or [{}])[0]
    if _get(st.get("predicate"), "bundle_digest") != digest or _get(_get(subj, "digest"), "sha256") != digest[7:]:
        return {"present": True, "ok": False, "note": "bundle_seal does not match the bundle: a field was edited, added or removed after the demo sealed it"}
    return {"present": True, "ok": True, "note": ""}


def check_bundle_shape(bundle: Mapping[str, Any], g: Mapping[str, Any]) -> list[str]:
    fail: list[str] = []
    if bundle.get("schema") != BUNDLE_SCHEMA:
        fail.append(f"bundle schema is {_json(bundle.get('schema'))}, expected {_json(BUNDLE_SCHEMA)}")
    mode = _get(bundle.get("admission_receipt"), "control_mode")
    hd = bundle.get("human_decision")
    if hd is not None:
        if not _is_map(hd) or not isinstance(hd.get("payload"), str) or not isinstance(hd.get("signatures"), list):
            fail.append("human_decision is not a signed decision envelope")
        elif mode != "human_approved":
            fail.append(f"human_decision present, but the admission's control_mode is {_json(mode)}")
    pay = bundle.get("payment")
    if g.get("verified") and g.get("decision") == "proceed":
        if not _is_map(pay):
            fail.append("payment record missing although Gate proceeded")
        elif pay.get("status") != "released":
            fail.append(f"payment record status is {_json(pay.get('status'))}, expected \"released\" after Gate proceeded")
    return fail


_B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def _b64ok(s: Any) -> bool:
    if not isinstance(s, str) or len(s) % 4 or not set(s) <= _B64_CHARS:
        return False
    try:
        base64.b64decode(s, validate=True)
        return True
    except Exception:
        return False


def _envelope_problems(env: Any, name: str) -> list[str]:
    if not _is_map(env):
        return [f"{name} is not an object"]
    p: list[str] = []
    if not isinstance(env.get("payloadType"), str):
        p.append(f"{name}.payloadType is not a string")
    if not _b64ok(env.get("payload")):
        p.append(f"{name}.payload is not base64")
    elif env.get("payloadType") == PAYLOAD_TYPE:
        try:
            json.loads(base64.b64decode(env["payload"]).decode("utf-8"))
        except Exception:
            p.append(f"{name}.payload is not a JSON statement")
    sigs = env.get("signatures")
    if not isinstance(sigs, list) or any(not _is_map(s) or not isinstance(s.get("keyid"), str) or not isinstance(s.get("sig"), str) for s in sigs):
        p.append(f"{name}.signatures is not a list of {{keyid, sig}} strings")
    return p


def readability_problems(bundle: Any) -> list[str]:
    """Problems that make a bundle unreadable (exit 2), matching JS readabilityProblems."""
    if not _is_map(bundle):
        return ["bundle is not a JSON object"]
    p: list[str] = []

    def walk(v: Any, at: str, depth: int) -> None:
        if len(p) > 20:
            return
        if depth > 64:
            p.append(f"nesting deeper than 64 at {at}")
            return
        if isinstance(v, bool) or v is None or isinstance(v, str):
            return
        if isinstance(v, float) or (isinstance(v, int) and abs(v) > 2 ** 53 - 1):
            p.append(f"unexpected non-integer number {v} at {at}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, f"{at}[{i}]", depth + 1)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x, f"{at}.{k}", depth + 1)

    walk(bundle, "bundle", 0)
    for f in ("admission_receipt", "declaration", "authority", "policy"):
        if bundle.get(f) is not None and not _is_map(bundle.get(f)):
            p.append(f"{f} is not an object")
    if bundle.get("gate_record") is not None:
        p.extend(_envelope_problems(bundle["gate_record"], "gate_record"))
    if bundle.get("approver") is not None and not _is_map(bundle.get("approver")):
        p.append("approver is not an object")
    return p


def parse_owner_pub(pub: Any) -> bytes | None:
    if not isinstance(pub, str):
        return None
    try:
        raw = base64.b64decode(pub, validate=True)
    except Exception:
        return None
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != pub:
        return None
    return raw


def device_key_id(raw: bytes) -> str:
    return "device:" + hashlib.sha256(raw).hexdigest()[:16]


def check_human_decision(bundle: Mapping[str, Any], g: Mapping[str, Any], pinned_owner_pub: str | None = None) -> dict[str, Any]:
    mode = _get(bundle.get("admission_receipt"), "control_mode")
    hd, ap = bundle.get("human_decision"), bundle.get("approver")
    out: dict[str, Any] = {"required": mode == "human_approved", "present": hd is not None, "ok": False,
                           "owner_pub": None, "owner_key_id": None, "pinned": bool(pinned_owner_pub),
                           "rules_signed_by_owner": None, "failures": []}
    fail = out["failures"].append

    def done() -> dict[str, Any]:
        out["ok"] = not out["failures"]
        return out
    if not out["required"]:
        out["ok"] = True
        return out
    if hd is None:
        fail("human-approved admission without the approver's signed human_decision")
        return done()
    if not _is_map(ap):
        fail("approver block (owner_pub) missing: the approver's own signature on human_decision cannot be checked")
        return done()
    raw = parse_owner_pub(ap.get("owner_pub"))
    if not raw:
        fail("approver.owner_pub is not a base64 32-byte Ed25519 public key")
        return done()
    out["owner_pub"] = ap["owner_pub"]
    if pinned_owner_pub and pinned_owner_pub != ap["owner_pub"]:
        fail("approver.owner_pub is not the pinned --owner-pub key")
        return done()
    kid = device_key_id(raw)
    out["owner_key_id"] = kid
    if ap.get("owner_key_id") != kid:
        fail("approver.owner_key_id does not match owner_pub")
    try:
        st = verify_envelope(dict(hd), ed25519_verifier({kid: raw}), expected_predicate_type=HUMAN_DECISION_PREDICATE)
    except Exception as exc:
        fail(f"human_decision signature does not verify against approver.owner_pub: {exc}")
        return done()
    p = st.get("predicate") if _is_map(st.get("predicate")) else {}
    subj = (st.get("subject") or [{}])[0]
    if _get(_get(subj, "digest"), "sha256") != document_digest(p)[7:] or _get(subj, "name") != "mp-demo-request:" + str(p.get("request_id")):
        fail("human_decision subject does not match its statement")
    sid = ap.get("session_id")
    if not isinstance(sid, str) or not sid:
        fail("approver.session_id missing")
    else:
        if _get(bundle.get("policy"), "policy_id") != "mp-demo-rules:" + sid:
            fail("approver.session_id is not the session of the operator-signed policy")
        if _get(bundle.get("declaration"), "delegation_id") != "deleg:" + sid:
            fail("approver.session_id is not the session of the admitted declaration")
    if p.get("schema") != "mp-demo-decision/v1":
        fail(f"human_decision schema is {_json(p.get('schema'))}")
    if p.get("session_id") != sid:
        fail("human_decision.session_id differs from approver.session_id")
    if p.get("request_id") != _get(bundle.get("admission_receipt"), "request_id") or p.get("request_id") != _get(bundle.get("declaration"), "request_id"):
        fail("human_decision.request_id is not the admitted request")
    declared = _digest_or_none(_get(bundle.get("declaration"), "action"))
    if p.get("action_digest") != declared:
        fail("human_decision.action_digest is not the admitted action")
    if g.get("verified") and p.get("action_digest") != g.get("action_digest"):
        fail("human_decision.action_digest is not the action Gate cleared")
    pay = bundle.get("payment")
    if _is_map(pay) and pay.get("status") == "released":
        try:
            if document_digest(_pay_action(pay)) != p.get("action_digest"):
                fail("human_decision.action_digest is not the payment executed")
        except Exception:
            fail("payment record unreadable")
    if p.get("decision") != "approve":
        fail(f"human_decision.decision is {_json(p.get('decision'))}, not \"approve\"")
    ce = bundle.get("control_event")
    if _is_map(ce) and ce.get("authentication_digest") != document_digest(hd):
        fail("control_event.authentication_digest does not bind this human_decision")
    if ap.get("rules_envelope") is not None:
        try:
            rs = verify_envelope(dict(ap["rules_envelope"]), ed25519_verifier({kid: raw}), expected_predicate_type=APPROVAL_RULES_PREDICATE)
            if _get(rs.get("predicate"), "session_id") != sid:
                fail("approver.rules_envelope is for a different session")
            if document_digest(ap["rules_envelope"]) != _get(bundle.get("policy"), "rules_envelope_digest"):
                fail("approver.rules_envelope is not the rules the operator-signed policy was built from")
            out["rules_signed_by_owner"] = True
        except Exception as exc:
            fail(f"approver.rules_envelope signature does not verify against approver.owner_pub: {exc}")
            out["rules_signed_by_owner"] = False
    return done()


def check_agent_chain(bundle: Mapping[str, Any], g: Mapping[str, Any], authority_keys: Mapping[str, bytes] | None,
                      role_keys_b64: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"present": _is_map(bundle.get("agent_chain")), "ok": False, "failures": [], "actors": [],
                           "hops": 0, "leaf_key_thumbprint": None, "pop_issued_at": None}

    def fail(m: str) -> dict[str, Any]:
        out["failures"].append("UW-07 agent chain: " + m)
        return out
    if not out["present"]:
        return fail("no per-actor delegation chain with proof of possession in this bundle")
    if not authority_keys:
        return fail("no authority public key supplied to verify the root mandate (pass --trusted-keys)")
    at = _parse_time(g.get("decided_at")) if (g.get("verified") and g.get("decided_at")) else _parse_time(_get(bundle.get("admission_receipt"), "issued_at"))
    if at is None:
        return fail("no decision time to verify the chain against")
    try:
        r = verify_agent_chain_for_action(bundle["agent_chain"], bundle.get("declaration") or {},
                                          verify_root=document_verifier(dict(authority_keys)),
                                          forbidden_keys=role_keys_b64, now=at + timedelta(seconds=1),
                                          max_pop_age=timedelta(seconds=61))
    except Exception as exc:
        return fail(str(exc))
    ch = bundle["agent_chain"]
    out["actors"] = [ch["mandate"].get("actor_id")] + [h.get("to_actor_id") for h in ch["delegations"]]
    out["hops"] = len(ch["delegations"])
    out["leaf_key_thumbprint"] = r["leaf_key_thumbprint"]
    out["pop_issued_at"] = r["pop"]["issued_at"]
    issued = _parse_time(r["pop"]["issued_at"])
    if issued and issued > at + timedelta(seconds=1):
        fail("proof of possession is dated after Gate's decision")
    if g.get("verified"):
        a = g.get("agent_chain")
        if not _is_map(a):
            fail("Gate's signed decision does not name an agent chain")
        else:
            if a.get("chain_digest") != r["receipt"]["chain_digest"]:
                fail("Gate decided on a different chain")
            if a.get("pop_digest") != r["pop_digest"] or a.get("pop_nonce") != r["pop"]["nonce"]:
                fail("Gate accepted a different proof of possession")
            if a.get("leaf_key_thumbprint") != r["leaf_key_thumbprint"]:
                fail("Gate saw a different presenting-agent key")
    out["ok"] = not out["failures"]
    return out


def verdict(bundle: Mapping[str, Any], report: Any, g: Mapping[str, Any], *, policy_keys: Mapping[str, bytes] | None,
            authority_keys: Mapping[str, bytes] | None, owner_pub: str | None, role_keys_b64: list[str]) -> dict[str, Any]:
    policy = check_policy_attestation(bundle, policy_keys)
    ex = check_execution(bundle, g)
    seal = check_bundle_seal(bundle, authority_keys)
    shape = check_bundle_shape(bundle, g)
    human = check_human_decision(bundle, g, owner_pub)
    agent = check_agent_chain(bundle, g, authority_keys, role_keys_b64)
    unanswered = list(report.payload()["summary"]["unanswered"])
    if not ex["ok"]:
        code = EXIT_NOT_CLEARED
    elif unanswered or not policy["ok"] or not seal["ok"] or shape or not human["ok"] or not agent["ok"]:
        code = EXIT_REFUSED
    else:
        code = EXIT_CLEARED
    reasons = (ex["failures"] + ([] if policy["ok"] else [policy["note"]]) + ([] if seal["ok"] else [seal["note"]])
               + shape + human["failures"] + agent["failures"]
               + ([f"{len(unanswered)} question(s) refused: {', '.join(unanswered)}"] if unanswered else []))
    return {"exit_status": code, "label": LABELS[code], "reasons": reasons, "policy_attestation": policy,
            "execution": ex, "bundle_seal": seal, "human_decision": human, "agent_chain": agent}


def _role_keys_b64(*key_sets: TrustedKeys | None) -> list[str]:
    out: list[str] = []
    for ks in key_sets:
        if ks is None:
            continue
        for entries in ks.keys.values():
            for raw in entries.values():
                b = base64.b64encode(raw).decode("ascii")
                if b not in out:
                    out.append(b)
    return out


def run(bundle: Any, keys: TrustedKeys | None, gate_keys: TrustedKeys | None, owner_pub: str | None) -> dict[str, Any]:
    report = assess(bundle, keys)
    g = check_gate_record(bundle, gate_keys.role("gate") if gate_keys else None)
    policy_keys = (gate_keys.role("policy") if gate_keys else None) or (keys.role("policy") if keys else None)
    v = verdict(bundle, report, g, policy_keys=policy_keys, authority_keys=keys.role("authority") if keys else None,
                owner_pub=owner_pub, role_keys_b64=_role_keys_b64(keys, gate_keys))
    return {"report": report, "gate_record_check": g, "verdict": v}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Underwriting checker with Gate / policy / approver / agent-chain verdict",
                                 epilog="exit: 0 CLEARED, 1 EVIDENCE REFUSED, 2 unreadable input, 3 ACTION NOT CLEARED")
    ap.add_argument("bundle", type=Path)
    ap.add_argument("--trusted-keys", type=Path)
    ap.add_argument("--gate-keys", type=Path)
    ap.add_argument("--owner-pub")
    ap.add_argument("--json", action="store_true")
    try:
        args = ap.parse_args(argv)
    except SystemExit:
        return EXIT_UNREADABLE

    def unreadable(m: str) -> int:
        print(f"error (unreadable input): {m}", file=sys.stderr)
        return EXIT_UNREADABLE
    try:
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        keys = TrustedKeys.load(args.trusted_keys) if args.trusted_keys else None
        gate_keys = TrustedKeys.load(args.gate_keys) if args.gate_keys else None
        if args.owner_pub is not None and not parse_owner_pub(args.owner_pub):
            raise ValueError("--owner-pub must be the approver's base64 32-byte Ed25519 public key")
    except Exception as exc:
        return unreadable(str(exc))
    bad = readability_problems(bundle)
    if bad:
        return unreadable("; ".join(bad[:5]))
    try:
        res = run(bundle, keys, gate_keys, args.owner_pub)
    except Exception as exc:
        return unreadable(str(exc))
    v, report, g = res["verdict"], res["report"], res["gate_record_check"]
    if args.json:
        print(json.dumps({**report.receipt(), "gate_record_check": g, "verdict": v}, indent=2, default=str))
    else:
        s = report.payload()["summary"]
        print("evidence_digest " + report.receipt()["evidence_digest"])
        print(f"answered {s['answered_count']}/{s['question_count']}  refused={_json(s['unanswered'])}  out_of_scope={_json(s['out_of_scope'])}")
        print("Gate record: " + ("none in bundle" if not g["present"] else ("NOT verified (" + g["note"] + ")" if not g["verified"] else "verified, decision " + str(g["decision"]).upper())))
        print("Policy: " + ("operator-signed" if v["policy_attestation"]["ok"] else "NOT operator-signed (" + v["policy_attestation"]["note"] + ")"))
        print("Bundle seal: " + ("verified" if v["bundle_seal"]["ok"] else "NOT verified (" + v["bundle_seal"]["note"] + ")"))
        a = v["agent_chain"]
        print("Agent chain (UW-07): " + ("verified, " + " -> ".join(map(str, a["actors"])) if a["ok"] else "NOT verified (" + "; ".join(a["failures"]) + ")"))
        h = v["human_decision"]
        if h["required"]:
            print("Approver: " + ("verified, device key " + str(h["owner_key_id"]) + ("; pinned" if h["pinned"] else "; NOT pinned") if h["ok"] else "NOT verified (" + "; ".join(h["failures"]) + ")"))
        print(f"VERDICT: {v['label']} (exit {v['exit_status']})")
        for reason in v["reasons"]:
            print("  - " + reason)
    return v["exit_status"]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
