"""End to end: bundles built from LIVE Border output, with real signatures, through the underwriting check."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from border.admission import document_digest, policy_digest
from border.intent_continuity import IntentContinuityError, prove_intent_continuity
from border.signed_fixtures import build_signed_admission, build_signed_continuity
from border.signing import TrustedKeys, generate_private_key, sign_document, verify_document
from border.underwriting import EXIT_BAD_INPUT, EXIT_OK, EXIT_REFUSED, assess, main

NOW = datetime(2026, 12, 11, 20, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).parents[1]
CONFORMANCE = ROOT / "conformance"
ALL_ANSWERABLE = ("UW-01", "UW-02", "UW-03", "UW-04", "UW-06", "UW-07", "UW-09", "UW-10")


def run_cli(bundle: dict, trusted: TrustedKeys | None) -> tuple[int, str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        bundle_path = Path(tmp) / "bundle.json"
        bundle_path.write_text(json.dumps(bundle))
        argv = [str(bundle_path)]
        if trusted is not None:
            keys_path = Path(tmp) / "keys.json"
            keys_path.write_text(json.dumps(trusted.to_json()))
            argv += ["--trusted-keys", str(keys_path)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()


def refused(report) -> tuple[str, ...]:
    return report.unanswered


class SharedPolicyDigestTests(unittest.TestCase):
    def test_admission_and_underwriting_agree_on_policy_digest(self) -> None:
        built = build_signed_admission(NOW)
        receipt = built.bundle["admission_receipt"]
        # The live controller binds the digest computed without the policy's own digest field...
        self.assertEqual(receipt["policy_digest"], policy_digest(built.policy))
        # ...and that differs from digesting the whole object, which is what underwriting used to do.
        self.assertNotEqual(receipt["policy_digest"], document_digest(built.policy))


class LiveBundleTests(unittest.TestCase):
    def test_live_output_with_human_approval_verifies_unedited(self) -> None:
        built = build_signed_admission(NOW, with_control=True)
        report = assess(built.bundle, built.trusted)
        self.assertEqual(report.answered, ALL_ANSWERABLE)
        self.assertEqual(refused(report), ())
        self.assertEqual(report.out_of_scope, ("UW-05", "UW-08"))
        self.assertEqual(built.bundle["admission_receipt"]["control_mode"], "human_approved")

    def test_live_output_autonomous_verifies_unedited(self) -> None:
        built = build_signed_admission(NOW, with_control=False)
        report = assess(built.bundle, built.trusted)
        self.assertEqual(report.answered, ALL_ANSWERABLE)
        self.assertEqual(built.bundle["admission_receipt"]["control_mode"], "autonomous")

    def test_cli_exits_zero_for_unedited_live_bundle(self) -> None:
        built = build_signed_admission(NOW)
        code, out, err = run_cli(built.bundle, built.trusted)
        self.assertEqual(code, EXIT_OK)
        self.assertIn("answered 8/10", err)
        self.assertNotIn("REFUSED", err)
        self.assertEqual(json.loads(out)["payload"]["summary"]["unanswered"], [])

    def test_edited_policy_refuses_and_exits_nonzero(self) -> None:
        built = build_signed_admission(NOW)
        edited = copy.deepcopy(built.bundle)
        edited["policy"]["permitted_routes"].append({"action_type": "payment.release", "target": "attacker.example"})
        report = assess(edited, built.trusted)
        self.assertEqual(refused(report), ("UW-02", "UW-03", "UW-06"))
        code, out, err = run_cli(edited, built.trusted)
        self.assertEqual(code, EXIT_REFUSED)
        self.assertIn("binding_mismatch", out)
        self.assertIn("REFUSED", err)

    def test_committed_example_verifies_with_committed_keys(self) -> None:
        bundle = json.loads((CONFORMANCE / "underwriting-example-bundle.json").read_text())
        keys = TrustedKeys.load(CONFORMANCE / "underwriting-example-keys.json")
        self.assertEqual(refused(assess(bundle, keys)), ())
        code, _, _ = run_cli(bundle, keys)
        self.assertEqual(code, EXIT_OK)

    def test_committed_example_is_exactly_what_the_generator_produces(self) -> None:
        built = build_signed_admission(datetime(2026, 12, 11, 20, 0, tzinfo=timezone.utc))
        committed = json.loads((CONFORMANCE / "underwriting-example-bundle.json").read_text())
        self.assertEqual(committed, built.bundle)
        self.assertNotIn("verified", json.dumps(committed).lower().replace("verified_", ""))

    def test_bad_input_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nope.json"
            path.write_text("{not json")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(path)]), EXIT_BAD_INPUT)


class SignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.built = build_signed_admission(NOW)
        self.bundle = copy.deepcopy(self.built.bundle)

    def assess(self):
        return assess(self.bundle, self.built.trusted)

    def test_no_trusted_keys_refuses_every_answer(self) -> None:
        report = assess(self.bundle, None)
        self.assertEqual(report.answered, ())
        self.assertEqual(refused(report), ALL_ANSWERABLE)
        code, _, err = run_cli(self.bundle, None)
        self.assertEqual(code, EXIT_REFUSED)
        self.assertIn("no trusted keys", err + json.dumps(report.payload()))

    def test_unrelated_trusted_keys_refuse(self) -> None:
        stranger = build_signed_admission(NOW, label="someone-else")
        self.assertEqual(refused(assess(self.bundle, stranger.trusted)), ALL_ANSWERABLE)

    def test_literal_verified_signature_is_not_a_signature(self) -> None:
        self.bundle["authority"]["signature"] = "verified"
        report = self.assess()
        self.assertFalse(next(f for f in report.findings if f.question_id == "UW-06").answered)
        self.assertFalse(next(f for f in report.findings if f.question_id == "UW-07").answered)

    def test_altered_authority_record_fails_signature_even_if_receipt_digest_is_patched(self) -> None:
        # An attacker who edits the authority record AND patches the receipt digest still lacks the key.
        self.bundle["authority"]["expires_at"] = "2099-01-01T00:00:00Z"
        self.bundle["admission_receipt"]["authority_receipt_digest"] = document_digest(self.bundle["authority"])
        report = self.assess()
        # Patching the receipt breaks the DSSE stamp, so everything is refused.
        self.assertEqual(refused(report), ALL_ANSWERABLE)

    def test_authority_signed_by_wrong_key_refuses_controls_and_chain_only(self) -> None:
        attacker = generate_private_key(b"\x07" * 32)
        forged = sign_document(
            {k: v for k, v in self.bundle["authority"].items() if k not in ("key_id", "signature")},
            "authority-key-1", attacker,
        )
        self.bundle["authority"] = forged
        # The receipt still binds the ORIGINAL authority digest, so binding also fails.
        report = self.assess()
        self.assertEqual(refused(report), ("UW-06", "UW-07"))

    def test_missing_or_forged_stamp_refuses_everything(self) -> None:
        del self.bundle["stamp"]
        self.assertEqual(refused(self.assess()), ALL_ANSWERABLE)
        self.bundle["stamp"] = copy.deepcopy(self.built.bundle["stamp"])
        self.bundle["stamp"]["signatures"][0]["sig"] = "A" * 86 + "=="
        self.assertEqual(refused(self.assess()), ALL_ANSWERABLE)

    def test_stamp_for_a_different_receipt_is_refused(self) -> None:
        other = build_signed_admission(NOW, with_control=False, label="underwriting-example")
        other_receipt_bundle = copy.deepcopy(self.bundle)
        other_receipt_bundle["admission_receipt"] = dict(other.bundle["admission_receipt"], admission_id="adm-other")
        self.assertEqual(refused(assess(other_receipt_bundle, self.built.trusted)), ALL_ANSWERABLE)

    def test_control_event_signed_with_the_authority_key_is_refused(self) -> None:
        built = build_signed_admission(NOW, with_control=True)
        bundle = copy.deepcopy(built.bundle)
        event = {k: v for k, v in bundle["control_event"].items() if k not in ("key_id", "signature")}
        # role confusion: the human-control record signed by the authority-issuer key
        bundle["control_event"] = sign_document(event, "authority-key-1", built.private_keys["authority"])
        report = assess(bundle, built.trusted)
        self.assertIn("UW-10", refused(report))

    def test_verify_document_primitives(self) -> None:
        keys = self.built.trusted.role("authority")
        self.assertTrue(verify_document(self.bundle["authority"], keys)[0])
        tampered = dict(self.bundle["authority"], status="revoked")
        self.assertFalse(verify_document(tampered, keys)[0])
        self.assertFalse(verify_document({k: v for k, v in self.bundle["authority"].items() if k != "signature"}, keys)[0])

    def test_trusted_keys_round_trip(self) -> None:
        again = TrustedKeys.from_json(self.built.trusted.to_json())
        self.assertEqual(dict(again.role("border")), dict(self.built.trusted.role("border")))
        with self.assertRaises(ValueError):
            TrustedKeys.from_json({"schema": "nope"})


class SignedContinuityTests(unittest.TestCase):
    def prove(self, c, mandate=None, hops=None, effect=None, current=True):
        return prove_intent_continuity(
            mandate or c.mandate, hops or c.delegations, effect or c.effect,
            mandate_is_current=lambda _id: current, clock=lambda: c.now, **c.verifiers(),
            allow_legacy=True,  # signed v0.1 continuity fixture
        )

    def test_really_signed_chain_is_admitted(self) -> None:
        c = build_signed_continuity(NOW)
        receipt = self.prove(c)
        self.assertEqual(receipt["verification"], "verified")
        self.assertNotIn("verified", {c.mandate["signature"], c.delegations[0]["signature"]})

    def test_literal_verified_placeholder_signature_is_rejected(self) -> None:
        c = build_signed_continuity(NOW)
        fake = dict(c.mandate, signature="verified")
        with self.assertRaises(IntentContinuityError):
            self.prove(c, mandate=fake)

    def test_altered_mandate_scope_is_rejected(self) -> None:
        c = build_signed_continuity(NOW)
        altered = copy.deepcopy(c.mandate)
        altered["scope"]["max_payment_amount_minor"] = 10**6
        with self.assertRaises(IntentContinuityError):
            self.prove(c, mandate=altered)

    def test_altered_delegation_is_rejected(self) -> None:
        c = build_signed_continuity(NOW)
        hops = copy.deepcopy(c.delegations)
        hops[1]["scope"]["payment_recipients"] = ["0xattacker"]
        with self.assertRaises(IntentContinuityError):
            self.prove(c, hops=hops)

    def test_revoked_mandate_is_refused(self) -> None:
        c = build_signed_continuity(NOW)
        with self.assertRaises(IntentContinuityError):
            self.prove(c, current=False)

    def test_swapped_recipient_at_the_final_effect_is_refused(self) -> None:
        c = build_signed_continuity(NOW)
        effect = copy.deepcopy(c.effect)
        effect["payment"]["recipient"] = "0xattacker"
        with self.assertRaises(IntentContinuityError):
            self.prove(c, effect=effect)


if __name__ == "__main__":
    unittest.main()
