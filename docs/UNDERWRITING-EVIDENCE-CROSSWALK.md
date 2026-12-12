# Agent underwriting evidence crosswalk v0.1

**What underwriters ask · what enterprises assert today · what can be emitted instead**

Insurers have begun underwriting autonomous agents, and the submission process asks
enterprises to demonstrate that they control those agents. Today those questions are
answered with assertions — a policy document, a paragraph, a named framework.
Underwriters increasingly treat missing evidence of controls as a risk signal rather
than a neutral blank.

This document maps the questions being asked to machine-generated evidence that could
answer them instead, using the artifacts emitted by Mandate, Border and Gate
(Apache-2.0, public).

**Scope and limits.** This is a mapping exercise, not a certification, an audit, or a
compliance claim. It asserts no relationship with any insurer, broker, certification
body or underwriter, and it does not claim that any policy would be bound or priced
differently as a result. Rows marked *not covered* are stated as plainly as the rows
marked *direct* — a crosswalk that claims everything is worth nothing.

---

## The artifacts

Border admission binds three independently sourced documents plus one optional
intervention, and the effective permit is their **intersection**. Border never widens
authority.

| Artifact | Required fields (abridged) |
|---|---|
| **Trip declaration** — what the agent intends | `subject_id`, `principal_id`, `delegation_id`, `manifest_digest`, `purpose`, `action`, `not_before`, `expires_at`, `audience`, `nonce` |
| **Authority receipt** — what was actually authorised | `subject_id`, `principal_id`, `delegation_id`, `action_digest`, `status`, `decision`, `not_before`, `expires_at`, `key_id`, `signature` |
| **Runtime policy** — what the destination permits | `policy_id`, `policy_version`, `policy_digest`, `audience`, `permitted_routes`, `requires_human_approval`, `override_permitted` |
| **Human control event** — who intervened, and could they | `event_id`, `mode`, `human_id`, `role`, `authority_ref`, `action_digest`, `original_decision`, `reason`, `policy_version`, `authentication_digest`, `co_approvers`, `signature` |
| **Admission receipt** — the bound decision | `admission_id`, `action_digest`, `declaration_digest`, `authority_receipt_digest`, `policy_digest`, `control_event_digest`, `control_mode`, `decision`, `issued_at`, `expires_at` |

The admission receipt carries **digests rather than copies**, so an evidence pack can
be handed to a third party without disclosing payloads, prompts or business data.

---

## The crosswalk

### 1. How is the AI used?
**Asserted today:** a narrative description of use cases.
**Emittable:** `purpose` and `action` on every trip declaration, bound per invocation.
**Status: partial.** `purpose` is explanatory context, not a permission wildcard —
enforcement uses the exact action type, target, payload digest, authority, policy and
time box. The evidence proves what was *done*, not that the narrative is complete.

### 2. What is its level of autonomy?
**Asserted today:** a category — "human in the loop", "supervised", "autonomous".
**Emittable:** `requires_human_approval` and `override_permitted` on the runtime
policy; `control_mode` on every admission receipt; `mode` on each human control event.
**Status: direct.** Autonomy stops being a self-declared category and becomes a
per-action field an underwriter can count. *"Human approval was required on 100% of
payment actions"* is a query, not a claim.

### 3. Is there a formal governance framework?
**Asserted today:** the name of a framework and a policy document.
**Emittable:** `policy_id`, `policy_version` and `policy_digest`, digest-bound into
every admission receipt.
**Status: direct.** "We have a framework" becomes "here is the exact policy version
that authorised this action, and here is the digest proving it was not edited
afterwards."

### 4. What data can it access, and does consent cover it?
**Asserted today:** a data-flow diagram and a DPIA.
**Emittable:** `manifest_digest`, `action_digest` and `audience` bind the exact scope
admitted.
**Status: partial.** Scope is bound and tamper-evident. **Consent lineage is not
modelled** — whether a legal basis covers that access is outside these artifacts.

### 5. Do contracts address AI use?
**Status: not covered.** A legal artifact. Nothing here speaks to it.

### 6. What security controls are in place?
**Asserted today:** a controls inventory.
**Emittable:** the admission binding itself — the intersection of declaration,
authority receipt and runtime policy, with signature failure, substitution, revoked
authority, expiration or unauthorized control as **non-overridable** failures. Before
execution, `verify_gate_context` rechecks the signed bindings against the current
candidate action and requires a live authority-status callback, so revocation after
admission is still effective.
**Status: direct**, for the specific control of authority narrowing and effect
enforcement. It is not a general security-controls attestation.

### 7. Third-party AI dependence and oversight
**Asserted today:** a vendor list.
**Emittable:** the `principal_id` → `delegation_id` → `subject_id` chain, proving
authority only narrowed across each hop.
**Status: direct, and this is the gap worth naming.** In a published test
(`experiments/intent-continuity-001`) against unmodified official SDKs — **A2A 1.1.0,
MCP 1.30.0, x402 2.25.0** — each of 14 altered or no-longer-valid messages passed
the SDKs' parsing and admission steps as **well-formed**. That is what those steps are
for: they check format, not whether the sender was authorised for that exact
action. Mandate and Border rejected all 14. Eleven are changes a verifier can see in
the message against the Mandate (a substituted caller, destination, method, body,
amount, recipient, resource, task, relay parent, or carrier). Three — a stale
Mandate, a revoked Mandate and an unverified payment — are *state conditions* that no
parser can see from the message alone. Scope of that test is SDK parsing and
admission, not remote servers or settlement.

*An enterprise using standard agent protocols currently has no protocol-level evidence
to offer for this question.*

### 8. Business reliance and alternative processes
**Status: not covered.** Operational continuity, not an admission-time property.

### 9. Is it monitored, and was code reviewed before deployment?
**Emittable:** continuous admission receipts and the pre-execution `verify_gate_context`
recheck with live authority status.
**Status: partial.** Runtime monitoring is evidenced. **Pre-deployment code review is
not** — a different control entirely.

### 10. Accountability — who approved this, and were they allowed to?
**Asserted today:** an approvals log, usually authentication records.
**Emittable:** `human_id`, `role`, `authority_ref`, `co_approvers`,
`authentication_digest`, `original_decision` and `reason` on a signed human control
event.
**Status: direct, and stronger than the question assumes.** *Authentication alone is
insufficient* — the human-authority callback must confirm that the person was
permitted to perform that intervention. Most approval logs prove who clicked, not
whether they were entitled to.

---

## Summary

| Underwriting question | Evidence status |
|---|---|
| Level of autonomy | **direct** |
| Formal governance framework | **direct** |
| Security controls — authority narrowing and effect enforcement | **direct** |
| Third-party dependence and oversight | **direct** |
| Accountability of human intervention | **direct** |
| How the AI is used | partial |
| Data access scope | partial — consent lineage not modelled |
| Monitoring and pre-deployment review | partial — review not covered |
| Contracts addressing AI use | not covered |
| Business reliance and alternatives | not covered |

Five of ten answerable with machine-generated, tamper-evident evidence today. Three
partial. Two outside scope entirely.

---

## Run it

The table above is a claim. `border/underwriting.py` is the check.

```bash
python -m border.underwriting conformance/underwriting-example-bundle.json \
    --trusted-keys conformance/underwriting-example-keys.json
```

It takes an admission bundle — the receipt plus the documents it bound — and
answers all ten questions mechanically, emitting a digest-bound receipt. A broker
does not have to take a vendor's word for any row; they run it against a client's
own traffic and read which come back answered.

**It verifies bindings and signatures rather than reading fields.** Every direct
answer re-derives the digest of the document it depends on and checks it against the
admission receipt, and the admission receipt, authority receipt and human-control
event must carry real Ed25519 signatures that verify against **keys you supply**
(`--trusted-keys`, public keys only; trust is never taken from the bundle). With no
trusted keys, or an unsigned or forged record, the affected questions are refused.
The bundle is the receipt plus its DSSE `stamp` plus the documents it bound. Every
policy digest in Border, including this check, comes from one shared function
(`border.admission.policy_digest`), so a bundle produced by a live
`BorderAdmissionController` verifies unedited. The example files are generated by
Border itself (`python -m border.signed_fixtures`); their keys are deterministic
test keys, not secrets. Exit status is `0` when every answerable question is
answered and `1` when any is refused. Edit one field of the policy after admission and the run goes
from

```text
answered 8/10  unanswered=[]  out_of_scope=['UW-05', 'UW-08']
```

to

```text
answered 5/10  unanswered=['UW-02', 'UW-03', 'UW-06']  out_of_scope=['UW-05', 'UW-08']
```

with the reason named: `binding_mismatch: policy_digest is sha256:…, supplied
document digests to sha256:…`. A form-filler would have answered cheerfully from
the edited content. That difference is the entire value of the artifact.

Two vocabularies are kept apart deliberately. **Coverage** is a property of the
artifact class — whether Border evidence can answer this kind of question at all,
fixed at design time. **Answered** is a property of the bundle in hand. A question
can be `direct` and unanswered, meaning the evidence was incomplete; it can never
be `not_covered` and answered.

## What this is not

- Not a certification, an audit opinion, or a compliance claim.
- Not a claim that any insurer, broker or certification body recognises these
  artifacts, or that coverage or pricing would change. None has been approached.
- Not a claim that Minority Prophet's aggregation research is validated by any of
  this. These are separate artifacts answering a separate question.
- Not a claim of completeness. The ten questions above are drawn from published
  governance questionnaires and certification risk categories; **a specific
  underwriter's submission will differ and should be mapped directly.**

Corrections are welcome and will be published. The prior version of this exercise —
the agent-security verifier matrix — was independently reproduced twice and produced
five substantive corrections, all shipped.
