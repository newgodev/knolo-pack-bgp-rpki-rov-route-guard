## Lane 3 Showcase Pack Submission: `knolo-pack-bgp-rpki-rov-route-guard` (Apache-2.0, Part of #294)

- **Repository:** https://github.com/newgodev/knolo-pack-bgp-rpki-rov-route-guard
- **License:** Apache-2.0 (`LICENSE` included; `knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, `scopes: ["files"]`, never `--allow-private`)
- **Pinned Knowledge Image:** `proof/bgp-rpki-rov-route-guard.knolo` (`8775` bytes, `5` chunks, byte-identical deterministic rebuild verified)
- **Pinned `byteSha256`:** `5a8f58240cd0ebe6a621505b0755827f8e90122d0ff21570643277c667b56070`
- **Pinned `stateRoot`:** `sha256-56f8760d1f73763aaff5fc89fd18e8f91a24bea2fadf9aa9e222d7eb57667010`
- **Independent Specification Oracle:** `3456` synthetic states cross-checked (`0` mismatches, `8` distinct runtime verdicts)
- **Pinned Packages:** `@knolo/cli@6.2.14`, `@knolo/box@0.1.4`, `@knolo/core@6.2.8`, `@knolo/mcp@0.2.7`
- **CI Workflow:** `.github/workflows/ci.yml` (Node 20 & Node 22 matrix running `npm ci --ignore-scripts --no-audit --no-fund`, `npm run demo`, `npm test`, and `npm run verify`)

### What This Pack Demonstrates

Synthetic BGP Route Origin Validation (RFC 6811), RPKI ROA cache staleness (`<= 45` min), maxLength and `/24` route-leak guard, and dual-peer plus IRR attestation hold for `NOT_FOUND` prefixes Knowledge Image pack with separated receipt integrity verification and an independent 3,456-state specification oracle.

- Separates Layer 1 (`knolo receipt verify` / `cite` + pinned `.knolo` SHA-256 & `stateRoot`) from Layer 2 (offline BGP RPKI ROV, ROA freshness, maxLength leak guard, and dual-peer attestation checker).
- Includes a completely independent specification oracle (`src/oracle.mjs`, zero shared code with `src/checker.mjs`) cross-checking **3456 synthetic states** with **0 mismatches**.
- Issues two distinct search receipts (`full-policy`: `qr_c88d45fcc7f744318ca5db27` citing all 5 rule chunks; `partial-policy`: `qr_7de03c41eedc431a85aff693` citing 2 rule chunks -> `ABSTAIN_INCOMPLETE_POLICY`), proves stale/incomplete fail-closed negative cases, proves 1-byte tampered pack and tampered receipt/pin fail closed, and passes Node 22, Real-Node-20 `DOMException` simulation, and `Object.freeze(Object.prototype)`.

> **Receipt vs. Claim Boundary:** A receipt is an integrity check; it does not prove an external claim is true.

### Local `knolo receipt verify` & `knolo receipt cite` Output (`@knolo/cli@6.2.14`)

**Full-Policy Receipt (`proof/full-policy.receipt.json`):**

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_c88d45fcc7f744318ca5db27",
  "byteSha256": "5a8f58240cd0ebe6a621505b0755827f8e90122d0ff21570643277c667b56070",
  "stateRoot": "sha256-56f8760d1f73763aaff5fc89fd18e8f91a24bea2fadf9aa9e222d7eb57667010",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-07fbad81702a89bc614d91464432d2184757de44666e5c2f1598a17ad9e3cfc2",
  "pack": {
    "byteSha256": "5a8f58240cd0ebe6a621505b0755827f8e90122d0ff21570643277c667b56070",
    "stateRoot": "sha256-56f8760d1f73763aaff5fc89fd18e8f91a24bea2fadf9aa9e222d7eb57667010"
  }
}
```

**Separate Partial-Policy Receipt (`proof/partial-policy.receipt.json`, `limit: 2` -> `ABSTAIN_INCOMPLETE_POLICY`):**

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_7de03c41eedc431a85aff693",
  "byteSha256": "5a8f58240cd0ebe6a621505b0755827f8e90122d0ff21570643277c667b56070",
  "stateRoot": "sha256-56f8760d1f73763aaff5fc89fd18e8f91a24bea2fadf9aa9e222d7eb57667010",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

### Synthetic Case Evaluation Summary

| Case ID | Expected Verdict | Actual Verdict | Layer 1 Receipt OK | Findings |
| --- | --- | --- | --- | ---: |
| `accept-not-found-dual-peer` | `ACCEPT_NOT_FOUND_WITH_DUAL_PEER` | `ACCEPT_NOT_FOUND_WITH_DUAL_PEER` | `True` | 0 |
| `accept-rpki-valid-route` | `ACCEPT_RPKI_VALID_ROUTE` | `ACCEPT_RPKI_VALID_ROUTE` | `True` | 0 |
| `hold-single-peer-not-found` | `HOLD_DUAL_PEER_ATTESTATION_REQUIRED` | `HOLD_DUAL_PEER_ATTESTATION_REQUIRED` | `True` | 1 |
| `negative-incomplete-null-origin-asn` | `ABSTAIN_INCOMPLETE_BGP_UPDATE` | `ABSTAIN_INCOMPLETE_BGP_UPDATE` | `True` | 1 |
| `negative-stale-roa-cache` | `ABSTAIN_STALE_RPKI_ROA_CACHE` | `ABSTAIN_STALE_RPKI_ROA_CACHE` | `True` | 1 |
| `reject-max-length-leak` | `REJECT_MAX_LENGTH_LEAK` | `REJECT_MAX_LENGTH_LEAK` | `True` | 1 |
| `reject-rpki-invalid-asn` | `REJECT_RPKI_INVALID_ASN` | `REJECT_RPKI_INVALID_ASN` | `True` | 1 |

### Entrant, License & AI Disclosure

- Human entrant `@newgodev` confirms full Apache-2.0 contribution rights and stands behind this submission.
- Disclosed AI coding and verification assistance was used alongside direct local and offline verification.
- A receipt is an integrity check; it does not prove an external claim is true.
