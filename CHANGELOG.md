# Changelog

## Unreleased

- Underwriting check: one shared `policy_digest` function for admission, Gate
  context and underwriting, so a bundle built from live `BorderAdmissionController`
  output verifies unedited (it previously digested the whole policy object and
  refused it).
- Underwriting check now verifies signatures: the DSSE admission stamp, the
  authority receipt and the human-control event, against verifier-supplied
  `--trusted-keys`. No trusted keys or a bad signature refuses the affected
  answers. New `border.signing` (Ed25519 document signatures, trusted-key file)
  and `border.signed_fixtures` (real signed fixtures from live Border code).
- `python -m border.underwriting` exits 1 when any answerable question is refused
  and 2 on unreadable input. An unattended admission (`control_mode: autonomous`)
  now answers UW-10.
- Refresh the underwriting example bundle (generated and signed, no placeholder
  signatures) and add `conformance/underwriting-example-keys.json`.
- Update the pinned Gate in the `sandbox` extra to 280712a.
- Correct SDK-test wording: the SDKs passed the altered messages as well-formed
  (format checks, not authorisation); 3 of the 14 are state conditions.

## 0.2.0 — 2026-08-13

- Add an optional provider-neutral Mandate adapter that binds independently
  verified requester and executor authority to one exact action without
  treating the relationship as delegation.
- Add a versioned authority-relation receipt schema, Notion example, Gate
  revalidation path, and adversarial conformance cases.

- Add a container-ready OpenID AIIM sandbox joining verified OAuth access,
  exact-action Border admission, a signed admission stamp, deterministic Gate
  enforcement, and a durable harmless echo runtime.
- Add MCP initialization and tool discovery, operator-gated outbound OPRM and
  PKCE test routes, `private_key_jwt`, key generation, and readiness surfaces.
- Add adversarial tests for invalid authority, route and cargo substitution,
  duplicate JSON keys, oversized requests, callback replay, and concurrent
  exactly-once retries.

## 0.1.0 — 2026-08-07

- Publish the provider-neutral admission receipt, authority adapters,
  declaration binding, human-intervention record, and conformance vectors.
- Define verifier independence as a required property without claiming that
  Border discovers shared organizational control.
- State the bounded-issuance requirement for resistance to compromised keys.
