"""Security fixes ported to Python Border on 2026-12-16 (Stage 3).

C1 operator-signed policy, C2 single-use human approvals, L1 canonical
base64, L2 nonce length, L3 cached-admit revalidation, H3 per-actor v0.2 hops
and agent proof of possession (with attacks), H4 chain revocation keys, and the
H2/H5 underwriting verdict CLI (exit 0/1/2/3, --owner-pub). The verdict fixtures
in tests/fixtures/stage2-js were produced by the JS demo on a LOCAL Miniflare
(not the live deployment), so these tests also check JS -> Python agreement.
"""
import base64
import copy
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from border.admission import AdmissionError, BorderAdmissionController, document_digest, stamp_bindings, verify_gate_context
from border.dsse import ed25519_signer, ed25519_verifier, sign_envelope, verify_envelope
from border.intent_continuity import (IntentContinuityError, actor_thumbprint, chain_revocation_keys, ed25519_key_pair_from_seed,
                                      prove_intent_continuity, sign_agent_pop, sign_as_actor, verify_agent_chain_for_action,
                                      verify_agent_chain_for_gate, verify_agent_pop)
from border.policy_attestation import POLICY_PREDICATE_TYPE, sign_policy
from border.signing import document_verifier, sign_document, verify_document
from border.single_use import InMemorySingleUseStore, SqliteSingleUseStore
from border import underwriting_verdict

from tests.test_admission import NOW, authority, control, declaration, policy

FIX = Path(__file__).parent / "fixtures" / "stage2-js"


def kp(label):
    priv, pub = ed25519_key_pair_from_seed(hashlib.sha256(("stage3-test-not-secret:" + label).encode()).digest())
    return {"priv": priv, "pub": pub, "th": actor_thumbprint(pub)}


OPERATOR = kp("operator-policy")
OTHER = kp("someone-else")
POLICY_V = ed25519_verifier({"operator-policy-key-1": base64.b64decode(OPERATOR["pub"])})


def attest(p, signer=OPERATOR, kid="operator-policy-key-1"):
    return sign_policy(p, kid, ed25519_signer(signer["priv"]))


class Clock:
    def __init__(self, t): self.t = t
    def __call__(self): return self.t


def signed_controller(clock=None):
    return BorderAdmissionController(verify_authority=lambda _r: True, verify_control=lambda _r: True,
                                     human_is_authorized=lambda _r: True, clock=clock or (lambda: NOW), verify_policy=POLICY_V)


class C1PolicyAttestation(unittest.TestCase):
    def test_unattested_policy_refused_by_default(self):
        r = declaration()
        with self.assertRaisesRegex(AdmissionError, "not operator-signed"):
            signed_controller().admit(r, authority(r), policy())
        no_key = BorderAdmissionController(verify_authority=lambda _r: True, verify_control=lambda _r: True,
                                           human_is_authorized=lambda _r: True, clock=lambda: NOW)
        with self.assertRaisesRegex(AdmissionError, "no operator policy key configured"):
            no_key.admit(r, authority(r), policy(), policy_attestation=attest(policy()))

    def test_forged_or_mismatched_attestation_refused(self):
        r = declaration()
        with self.assertRaisesRegex(AdmissionError, "policy attestation rejected"):
            signed_controller().admit(r, authority(r), policy(), policy_attestation=attest(policy(), OTHER))
        # an attestation over a different policy (agent widened its own rules)
        wide = policy(permitted_routes=[{"action_type": "repository.read", "target": "repo.example/issues/7"},
                                        {"action_type": "payment.release", "target": "*"}])
        with self.assertRaises(AdmissionError):
            signed_controller().admit(r, authority(r), wide, policy_attestation=attest(policy()))
        with self.assertRaisesRegex(AdmissionError, "policy_digest does not match"):
            attest(dict(policy(), requires_human_approval=True))

    def test_operator_signed_policy_admits_and_gate_rechecks(self):
        r, a, p = declaration(), None, policy()
        a = authority(r)
        res = signed_controller().admit(r, a, p, policy_attestation=attest(p))
        self.assertEqual(res.outcome, "admit")
        b = stamp_bindings(res.receipt, "pre_execution")
        kw = dict(verify_border_stamp=lambda _b: True, authority_is_current=lambda _a: True, now=NOW, allow_reuse=True)
        verify_gate_context(b, res.receipt, r, a, p, r["action"], None, policy_attestation=attest(p), verify_policy=POLICY_V, **kw)
        with self.assertRaisesRegex(AdmissionError, "not operator-signed"):
            verify_gate_context(b, res.receipt, r, a, p, r["action"], None, verify_policy=POLICY_V, **kw)


class C2SingleUse(unittest.TestCase):
    def approved(self, nonce="0123456789abcdef", control_nonce="fedcba9876543210"):
        r = declaration(); r["nonce"] = nonce
        a, p = authority(r), policy(requires_human_approval=True)
        c = control(r, nonce=control_nonce)
        res = signed_controller().admit(r, a, p, c, policy_attestation=attest(p))
        self.assertEqual(res.outcome, "admit", res)
        return r, a, p, c, res.receipt

    def gate(self, store, r, a, p, c, rec):
        return verify_gate_context(stamp_bindings(rec, "pre_execution"), rec, r, a, p, r["action"], c,
                                   verify_border_stamp=lambda _b: True, authority_is_current=lambda _a: True, now=NOW,
                                   policy_attestation=attest(p), verify_policy=POLICY_V, single_use_store=store)

    def test_one_approval_releases_one_action(self):
        for name, store in [("memory", InMemorySingleUseStore()), ("sqlite", SqliteSingleUseStore(tempfile.mkdtemp() + "/su.sqlite3"))]:
            with self.subTest(store=name):
                args = self.approved()
                self.gate(store, *args)
                with self.assertRaisesRegex(AdmissionError, "approval already used \\(single-use\\): human:decl:"):
                    self.gate(store, *args)

    def test_all_or_nothing(self):
        store = InMemorySingleUseStore()
        self.gate(store, *self.approved("decl-nonce-AAAAAAAA", "ctrl-nonce-11111111"))
        # same approval reused for a fresh declaration: refused, and the fresh declaration nonce is NOT burned
        with self.assertRaisesRegex(AdmissionError, "human:approval:ctrl-nonce-11111111"):
            self.gate(store, *self.approved("decl-nonce-BBBBBBBB", "ctrl-nonce-11111111"))
        self.gate(store, *self.approved("decl-nonce-BBBBBBBB", "ctrl-nonce-22222222"))

    def test_store_required_unless_explicit_reuse(self):
        r, a, p, c, rec = self.approved()
        with self.assertRaisesRegex(AdmissionError, "single-use store required"):
            self.gate(None, r, a, p, c, rec)

    def test_sqlite_survives_reopen(self):
        db = tempfile.mkdtemp() + "/su.sqlite3"
        args = self.approved()
        self.gate(SqliteSingleUseStore(db), *args)
        with self.assertRaisesRegex(AdmissionError, "already used"):
            self.gate(SqliteSingleUseStore(db), *args)


class L1L2L3(unittest.TestCase):
    def test_l1_non_canonical_base64_refused(self):
        k = kp("l1")
        env = attest(policy())
        verify_envelope(copy.deepcopy(env), POLICY_V, expected_predicate_type=POLICY_PREDICATE_TYPE)
        bad = copy.deepcopy(env); s = bad["signatures"][0]["sig"]
        bad["signatures"][0]["sig"] = s[:-2] + ("B" if s[-2] == "A" else "A") + "="  # same bytes, non-canonical text
        with self.assertRaises(AdmissionError):
            verify_envelope(bad, POLICY_V, expected_predicate_type=POLICY_PREDICATE_TYPE)
        bad = copy.deepcopy(env); bad["payload"] = bad["payload"].rstrip("=") + " "
        with self.assertRaises(AdmissionError):
            verify_envelope(bad, POLICY_V, expected_predicate_type=POLICY_PREDICATE_TYPE)
        doc = sign_document({"a": 1}, "k1", k["priv"])
        self.assertTrue(verify_document(doc, {"k1": base64.b64decode(k["pub"])})[0])
        d2 = dict(doc, signature=doc["signature"][:-2] + ("B" if doc["signature"][-2] == "A" else "A") + "=")
        self.assertFalse(verify_document(d2, {"k1": base64.b64decode(k["pub"])})[0])

    def test_l2_short_or_non_string_nonce_refused(self):
        for n in ["short", 12345, None, "fifteen-chars!!"]:
            r = declaration(); r["nonce"] = n
            with self.assertRaisesRegex(AdmissionError, "at least 16 characters"):
                signed_controller().admit(r, authority(r), policy(), policy_attestation=attest(policy()))

    def test_l3_cached_admit_revalidates_time(self):
        clock = Clock(NOW)
        ctl, r = signed_controller(clock), declaration()
        a, p = authority(r), policy()
        self.assertEqual(ctl.admit(r, a, p, policy_attestation=attest(p)).outcome, "admit")
        self.assertEqual(ctl.admit(r, a, p, policy_attestation=attest(p)).outcome, "admit")  # idempotent retry
        clock.t = NOW + timedelta(minutes=45)  # authority expired at 20:30
        with self.assertRaises(AdmissionError):
            ctl.admit(r, a, p, policy_attestation=attest(p))


T0 = datetime(2026, 12, 16, 20, 0, tzinfo=timezone.utc)
def iso(t): return t.strftime("%Y-%m-%dT%H:%M:%SZ")
ROOT = kp("root"); A = {n: kp(n) for n in ["orch", "research", "payments", "attacker"]}
ROOT_V = document_verifier({"owner:acme": base64.b64decode(ROOT["pub"])})


def scope(mx, res="invoice:123"):
    return {"actions": ["http.request"], "destinations": ["https://vendor.example/payments"], "methods": ["POST"], "resources": [res],
            "body_digests": ["sha256:" + "a" * 64], "payment_networks": ["eip155:8453"], "payment_assets": ["USDC"], "payment_recipients": ["0xvendor"],
            "max_payment_amount_minor": mx}


def mandate(schema="mandate/v0.2", res="invoice:123"):
    m = {"schema": schema, "mandate_id": "mandate:t", "owner_id": "owner:acme", "actor_id": "agent:orch", "actor_key_thumbprint": A["orch"]["th"],
         "actor_pub": A["orch"]["pub"], "machine_id": "machine:c", "task_id": "task:invoice-123", "audience": "vendor.example", "scope": scope(10000, res),
         "not_before": iso(T0 - timedelta(minutes=10)), "expires_at": iso(T0 + timedelta(minutes=30)), "issued_at": iso(T0 - timedelta(minutes=11)),
         "nonce": "mandate-nonce-000000001"}
    if schema != "mandate/v0.2": m.pop("actor_pub")
    return sign_document(m, "owner:acme", ROOT["priv"])


def hop(parent, src, dst, i, signer=None, **over):
    res = over.pop("res", "invoice:123")
    h = {"schema": "mandate-delegation/v0.2", "hop_id": "hop:%d" % i, "from_actor_id": "agent:" + src, "from_actor_key_thumbprint": A[src]["th"],
         "from_actor_pub": A[src]["pub"], "to_actor_id": "agent:" + dst, "to_actor_key_thumbprint": A[dst]["th"], "to_actor_pub": A[dst]["pub"],
         "to_machine_id": "machine:" + dst, "task_id": "task:invoice-123", "audience": "vendor.example", "parent_digest": document_digest(parent),
         "protocol_in": "a2a", "protocol_out": "mcp", "scope": scope(9500 - i, res), "not_before": iso(T0 - timedelta(minutes=5)),
         "expires_at": iso(T0 + timedelta(minutes=20)), "issued_at": iso(T0 - timedelta(minutes=6)), "nonce": "hop-nonce-00000000000%d" % i}
    h.update(over)
    s = signer or A[src]
    return sign_as_actor(h, s["priv"], s["pub"])


def chain(res="invoice:123"):
    m = mandate(res=res); h1 = hop(m, "orch", "research", 1, res=res); h2 = hop(h1, "research", "payments", 2, res=res)
    eff = {"task_id": "task:invoice-123", "actor_id": "agent:payments", "actor_key_thumbprint": A["payments"]["th"], "machine_id": "machine:payments",
           "action": "http.request", "destination": "https://vendor.example/payments", "method": "POST", "resource": res,
           "body_digest": "sha256:" + "a" * 64, "payment": {"network": "eip155:8453", "asset": "USDC", "recipient": "0xvendor", "amount_minor": 8700}}
    return m, [h1, h2], eff


def prove(m, hops, eff, **kw):
    return prove_intent_continuity(m, hops, eff, verify_mandate=ROOT_V, verify_delegation=lambda _d: True,
                                   mandate_is_current=lambda _m: True, clock=lambda: T0, **kw)


def pop(r, signer=None, age=5, **over):
    b = {"mandate_id": r["mandate_id"], "chain_digest": r["chain_digest"], "effect_digest": r["final_effect_digest"], "audience": r["audience"],
         "nonce": "pop-nonce-0000000001", "issued_at": iso(T0 - timedelta(seconds=age))}
    b.update(over)
    s = signer or A["payments"]
    return sign_agent_pop(b, s["priv"], s["pub"])


def strip(d):
    x = copy.deepcopy(d); x.pop("signature"); x.pop("key_id"); return x


class H3PerActorChain(unittest.TestCase):
    def test_three_actor_chain_verifies(self):
        m, hops, eff = chain()
        r = prove(m, hops, eff)
        self.assertEqual(r["final_actor_key_thumbprint"], A["payments"]["th"])
        g = verify_agent_chain_for_gate(r, m, hops, eff, pop(r), now=T0)
        self.assertEqual(g["pop_nonce"], "pop-nonce-0000000001")
        self.assertEqual(g["leaf_key_thumbprint"], A["payments"]["th"])

    def test_attacks_refused(self):
        m, (h1, h2), eff = chain()
        x = strip(h1); x["from_actor_pub"] = A["attacker"]["pub"]; x["from_actor_key_thumbprint"] = A["attacker"]["th"]
        f1 = sign_as_actor(x, A["attacker"]["priv"], A["attacker"]["pub"])
        cases = {
            "signed by another actor, labelled as the delegator": [sign_document(strip(h1), A["orch"]["th"], A["research"]["priv"]), h2],
            "delegator key not bound by the parent": [f1, hop(f1, "research", "payments", 2)],
            "relabelled thumbprint": [hop(m, "orch", "research", 1, to_actor_key_thumbprint=A["attacker"]["th"]), h2],
            "shared key down the chain": [h1, hop(h1, "research", "payments", 2, to_actor_pub=A["orch"]["pub"], to_actor_key_thumbprint=A["orch"]["th"])],
            "scope widened, signature kept": [dict(h1, scope=scope(20000)), h2],
        }
        for name, hops in cases.items():
            with self.subTest(name):
                e = dict(eff, actor_key_thumbprint=hops[-1].get("to_actor_key_thumbprint"))
                with self.assertRaises((IntentContinuityError, AdmissionError, ValueError)):
                    prove(m, hops, e)

    def test_role_key_as_actor_refused(self):
        m, hops, eff = chain()
        with self.assertRaises((IntentContinuityError, ValueError)):
            prove(m, hops, eff, forbidden_keys=[A["research"]["pub"]])

    def test_legacy_v01_refused_unless_allowed(self):
        m = mandate("mandate/v0.1")
        h = strip(chain()[1][0]); h["schema"] = "mandate-delegation/v0.1"; h["parent_digest"] = document_digest(m)
        for k in ("from_actor_pub", "to_actor_pub"): h.pop(k)
        h = sign_document(h, "owner:acme", ROOT["priv"])
        eff = dict(chain()[2], actor_id="agent:research", actor_key_thumbprint=A["research"]["th"], machine_id="machine:research")
        with self.assertRaisesRegex(IntentContinuityError, "(?i)legacy|v0.1|unsupported"):
            prove(m, [h], eff)
        self.assertEqual(prove(m, [h], eff, allow_legacy=True)["schema"], "border-intent-continuity/v0.1")

    def test_pop_attacks_refused(self):
        m, hops, eff = chain(); r = prove(m, hops, eff)
        leaf = A["payments"]["pub"]
        expect = {"mandate_id": r["mandate_id"], "chain_digest": r["chain_digest"], "effect_digest": r["final_effect_digest"], "audience": r["audience"]}
        tampered = pop(r); tampered["payload"] = base64.b64encode(base64.b64decode(tampered["payload"]).replace(b"pop-nonce-0000000001", b"pop-nonce-0000000002")).decode()
        cases = {"wrong key": pop(r, A["research"]), "tampered": tampered, "stale": pop(r, age=120), "future": pop(r, age=-30),
                 "different effect": pop(r, effect_digest="sha256:" + "f" * 64), "different audience": pop(r, audience="evil.example"),
                 "short nonce": pop(r, nonce="short"), "missing": None}
        for name, env in cases.items():
            with self.subTest(name):
                with self.assertRaises(IntentContinuityError):
                    verify_agent_pop(env, actor_pub=leaf, expect=expect, now=T0)
        with self.assertRaisesRegex(IntentContinuityError, "leaf agent key differs"):
            verify_agent_chain_for_gate(dict(r, final_actor_key_thumbprint=A["attacker"]["th"]), m, hops, eff, pop(r), now=T0)
        with self.assertRaisesRegex(IntentContinuityError, "chain does not match"):
            verify_agent_chain_for_gate(r, m, hops[:1], eff, pop(r), now=T0)


class H4RevocationKeys(unittest.TestCase):
    def test_every_hop_actor_and_key_listed(self):
        m, hops, _ = chain()
        keys = chain_revocation_keys(m, hops)
        self.assertEqual(keys[0], "mandate:mandate:t")
        for h in hops:
            self.assertIn("hop:" + h["hop_id"], keys)
            self.assertIn("delegation:" + h["hop_id"], keys)  # same ids as the JS Worker (parity-checked)
        for n in ("orch", "research", "payments"):
            self.assertIn("actor:agent:" + n, keys)
            self.assertIn("key:" + A[n]["th"], keys)
        self.assertEqual(len(keys), len(set(keys)))


class H3HumanPath(unittest.TestCase):
    def setUp(self):
        self.action = {"type": "http.request", "target": "https://vendor.example/payments", "payload_digest": "sha256:" + "a" * 64}
        self.decl = {"schema": "trip-declaration/v1", "request_id": "invoice-123", "subject_id": "agent:payments", "principal_id": "owner:acme",
                     "delegation_id": "d", "audience": "vendor.example", "action": self.action}
        m, hops, eff = chain(res="request:invoice-123")
        r = prove(m, hops, eff)
        self.agent_chain = {"mandate": m, "delegations": hops, "effect": eff, "pop": pop(r)}

    def test_valid_and_mismatches(self):
        res = verify_agent_chain_for_action(self.agent_chain, self.decl, verify_root=ROOT_V, now=T0)
        self.assertEqual(res["leaf_key_thumbprint"], A["payments"]["th"])
        self.assertIn("key:" + A["payments"]["th"], res["revocation_keys"])
        for field, val in [("subject_id", "agent:research"), ("principal_id", "owner:other"), ("audience", "other.example")]:
            with self.subTest(field):
                with self.assertRaisesRegex(AdmissionError, "agent chain rejected"):
                    verify_agent_chain_for_action(self.agent_chain, dict(self.decl, **{field: val}), verify_root=ROOT_V, now=T0)
        with self.assertRaisesRegex(AdmissionError, "agent chain rejected"):
            verify_agent_chain_for_action(dict(self.agent_chain, pop=None), self.decl, verify_root=ROOT_V, now=T0)


@unittest.skipUnless(FIX.exists(), "JS stage-2 fixtures not present")
class H2H5VerdictCli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = underwriting_verdict.main([str(a) for a in args])
        return code, out.getvalue() + err.getvalue()

    def keys(self):
        return ["--trusted-keys", FIX / "keys-v2.json", "--gate-keys", FIX / "gate-keys-v2.json"]

    def test_exit_codes_match_js(self):
        for name, want in [("bundle-ok-v2.json", 0), ("bundle-auto-v2.json", 0), ("bundle-gate-refused-v2.json", 3)]:
            with self.subTest(name):
                self.assertEqual(self.run_cli(FIX / name, *self.keys())[0], want)

    def test_owner_pub_pinning(self):
        b = json.loads((FIX / "bundle-ok-v2.json").read_text())
        self.assertEqual(self.run_cli(FIX / "bundle-ok-v2.json", *self.keys(), "--owner-pub", b["approver"]["owner_pub"])[0], 0)
        self.assertEqual(self.run_cli(FIX / "bundle-ok-v2.json", *self.keys(), "--owner-pub", OTHER["pub"])[0], 1)
        self.assertEqual(self.run_cli(FIX / "bundle-ok-v2.json", *self.keys(), "--owner-pub", "not-a-key")[0], 2)

    def test_tampering_refused_and_unreadable(self):
        b = json.loads((FIX / "bundle-ok-v2.json").read_text())
        with tempfile.TemporaryDirectory() as d:
            for name, mutate in [("payment amount", lambda x: x["payment"].__setitem__("amount_minor", 999999)),
                                 ("approver swapped", lambda x: x["approver"].__setitem__("owner_pub", OTHER["pub"])),
                                 ("agent chain dropped", lambda x: x.pop("agent_chain"))]:
                with self.subTest(name):
                    y = copy.deepcopy(b); mutate(y)
                    p = Path(d) / "t.json"; p.write_text(json.dumps(y))
                    self.assertIn(self.run_cli(p, *self.keys())[0], (1, 3))
            p = Path(d) / "bad.json"; p.write_text("{not json")
            self.assertEqual(self.run_cli(p, *self.keys())[0], 2)
        self.assertNotEqual(self.run_cli(FIX / "bundle-ok-v2.json")[0], 0)  # no trusted keys: never CLEARED


if __name__ == "__main__":
    unittest.main()
