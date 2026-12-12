from __future__ import annotations

import copy
import unittest
from datetime import datetime, timezone

from border.admission import document_digest
from border.dsse import admission_statement, ed25519_signer, sign_envelope
from border.signed_fixtures import DECISION_POINT, KEY_IDS, build_signed_admission
from border.signing import sign_document
from border.underwriting import (
    UNDERWRITING_SCHEMA,
    Coverage,
    assess,
)

NOW = datetime(2026, 12, 11, 20, 0, tzinfo=timezone.utc)


class Fixture:
    """A real admission (live controller, real Ed25519 signatures) the tests may tamper with."""

    def __init__(self, *, with_control_event: bool = False) -> None:
        self.built = build_signed_admission(NOW, with_control=with_control_event)
        self.bundle = copy.deepcopy(self.built.bundle)
        self.trusted = self.built.trusted

    def assess(self):
        return assess(self.bundle, self.trusted)

    def reseal(self) -> None:
        """Re-bind the receipt and re-sign the stamp after an edit, as a holder of every key could.

        Used only to reach field-level checks that signatures would otherwise stop first.
        """

        receipt = self.bundle["admission_receipt"]
        receipt["control_event_digest"] = (
            document_digest(self.bundle["control_event"]) if "control_event" in self.bundle else None
        )
        self.bundle["stamp"] = sign_envelope(
            admission_statement(receipt, DECISION_POINT), KEY_IDS["border"],
            ed25519_signer(self.built.private_keys["border"]),
        )


def bundle(*, with_control_event: bool = False) -> dict:
    return Fixture(with_control_event=with_control_event).bundle


def finding(report, qid):
    return next(f for f in report.findings if f.question_id == qid)


class ShapeTests(unittest.TestCase):
    def test_ten_questions_are_asked(self) -> None:
        report = Fixture().assess()
        self.assertEqual(len(report.findings), 10)
        self.assertEqual(report.schema, UNDERWRITING_SCHEMA)

    def test_bundle_without_receipt_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            assess({"declaration": {}})

    def test_receipt_without_request_id_is_rejected(self) -> None:
        f = Fixture()
        f.bundle["admission_receipt"].pop("request_id")
        with self.assertRaises(ValueError):
            f.assess()


class CleanBundleTests(unittest.TestCase):
    def test_direct_questions_are_answered(self) -> None:
        report = Fixture(with_control_event=True).assess()
        for qid in ("UW-02", "UW-03", "UW-06", "UW-07", "UW-10"):
            self.assertTrue(finding(report, qid).answered, f"{qid} should be answered")

    def test_eight_of_ten_answered_without_a_control_event(self) -> None:
        # The controller records an unattended admission as 'autonomous': UW-10 answers
        # honestly that no human intervention is claimed.
        f = Fixture()
        self.assertEqual(f.bundle["admission_receipt"]["control_mode"], "autonomous")
        report = f.assess()
        self.assertEqual(len(report.answered), 8)  # 5 direct + 3 partial
        self.assertEqual(report.unanswered, ())
        self.assertEqual(report.out_of_scope, ("UW-05", "UW-08"))

    def test_out_of_scope_questions_are_never_answered(self) -> None:
        report = Fixture(with_control_event=True).assess()
        for qid in ("UW-05", "UW-08"):
            f = finding(report, qid)
            self.assertIs(f.coverage, Coverage.NOT_COVERED)
            self.assertFalse(f.answered)


class TamperTests(unittest.TestCase):
    """The difference between evidence and a form-filler."""

    def test_edited_policy_breaks_the_binding_and_refuses(self) -> None:
        f = Fixture()
        f.bundle["policy"]["requires_human_approval"] = True  # edited after admission
        report = f.assess()
        autonomy = finding(report, "UW-02")
        self.assertFalse(autonomy.answered)
        self.assertTrue(any("binding_mismatch" in m for m in autonomy.missing))

    def test_edited_policy_also_fails_governance_and_controls(self) -> None:
        f = Fixture()
        f.bundle["policy"]["policy_version"] = "8"
        report = f.assess()
        self.assertFalse(finding(report, "UW-03").answered)
        self.assertFalse(finding(report, "UW-06").answered)
        self.assertEqual(report.unanswered, ("UW-02", "UW-03", "UW-06"))

    def test_edited_declaration_fails_controls(self) -> None:
        f = Fixture()
        f.bundle["declaration"]["purpose"] = "Something else entirely"
        controls = finding(f.assess(), "UW-06")
        self.assertFalse(controls.answered)
        self.assertTrue(any("declaration_digest" in m for m in controls.missing))

    def test_swapped_subject_breaks_the_delegation_chain(self) -> None:
        f = Fixture()
        f.bundle["authority"]["subject_id"] = "agent-2"
        third_party = finding(f.assess(), "UW-07")
        self.assertFalse(third_party.answered)
        self.assertTrue(any("subject_id disagrees" in m for m in third_party.missing))

    def test_non_admit_decision_is_not_a_pass(self) -> None:
        f = Fixture()
        f.bundle["admission_receipt"]["decision"] = "secondary"
        self.assertFalse(finding(f.assess(), "UW-06").answered)

    def test_forged_control_event_is_rejected(self) -> None:
        f = Fixture(with_control_event=True)
        f.bundle["control_event"]["human_id"] = "human-9"  # not the human who was bound
        accountability = finding(f.assess(), "UW-10")
        self.assertFalse(accountability.answered)
        self.assertTrue(any("binding_mismatch" in m for m in accountability.missing))

    def test_control_event_missing_its_authority_ref_fails(self) -> None:
        f = Fixture(with_control_event=True)
        event = {k: v for k, v in f.bundle["control_event"].items() if k != "authority_ref"}
        f.bundle["control_event"] = sign_document(event, KEY_IDS["control"], f.built.private_keys["control"])
        f.reseal()  # every digest and signature is valid; only the field is missing
        report = f.assess()
        self.assertFalse(finding(report, "UW-10").answered)
        self.assertIn("authority_ref", finding(report, "UW-10").missing)

    def test_control_event_omitted_while_receipt_names_one_is_refused(self) -> None:
        f = Fixture(with_control_event=True)
        del f.bundle["control_event"]
        accountability = finding(f.assess(), "UW-10")
        self.assertFalse(accountability.answered)


class ReceiptTests(unittest.TestCase):
    def test_receipt_is_deterministic(self) -> None:
        a = Fixture().assess().receipt()
        b = Fixture().assess().receipt()
        self.assertEqual(a["evidence_digest"], b["evidence_digest"])

    def test_receipt_digest_changes_when_evidence_changes(self) -> None:
        base = Fixture().assess().receipt()["evidence_digest"]
        altered = Fixture()
        altered.bundle["policy"]["policy_version"] = "8"
        self.assertNotEqual(base, altered.assess().receipt()["evidence_digest"])

    def test_summary_counts_are_consistent(self) -> None:
        summary = Fixture(with_control_event=True).assess().receipt()["payload"]["summary"]
        self.assertEqual(summary["question_count"], 10)
        self.assertEqual(
            summary["answered_count"] + len(summary["unanswered"]) + len(summary["out_of_scope"]),
            10,
        )


if __name__ == "__main__":
    unittest.main()
