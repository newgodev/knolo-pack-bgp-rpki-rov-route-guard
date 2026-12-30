# knolo-pack-bgp-rpki-rov-route-guard

Synthetic BGP Route Origin Validation (RFC 6811), RPKI ROA cache staleness (`<= 45` min), maxLength and `/24` route-leak guard, and dual-peer plus IRR attestation hold for `NOT_FOUND` prefixes Knowledge Image pack with separated receipt integrity verification and an independent 3,456-state specification oracle.

> **Receipt vs. Claim Boundary:** A receipt is an integrity check; it does not prove an external claim is true.

## Pinned Knowledge Image & Tool Versions

- **License:** Apache-2.0 (`LICENSE`; exported with `knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, `scopes: ["files"]`, never `--allow-private`)
- **Knowledge Image:** `proof/bgp-rpki-rov-route-guard.knolo` (`8775` bytes, `5` rule chunks, byte-identical deterministic rebuild verified)
- **Pinned `byteSha256`:** `5a8f58240cd0ebe6a621505b0755827f8e90122d0ff21570643277c667b56070`
- **Pinned `stateRoot`:** `sha256-56f8760d1f73763aaff5fc89fd18e8f91a24bea2fadf9aa9e222d7eb57667010`
- **Independent Specification Oracle:** `3456` synthetic states cross-checked (`0` mismatches, `8` distinct runtime verdicts)
- **Pinned Packages:** `@knolo/cli@6.2.14`, `@knolo/box@0.1.4`, `@knolo/core@6.2.8`, `@knolo/mcp@0.2.7`

## Architecture (Separated Layers)

1. **Layer 1 (`src/knolo-harness.mjs`):** Builds and exports the Apache-2.0 Knowledge Image via `@knolo/box@0.1.4`, executes two separate offline `@knolo/mcp@0.2.7` stdio searches (`full-policy` with `limit: 8` citing all 5 rule chunks and `partial-policy` with `limit: 2` citing 2 rule chunks -- each with its own distinct `qr_` receipt), and verifies/cites redacted bundles via `@knolo/cli@6.2.14`.
2. **Layer 2 (`src/checker.mjs` + `src/safe-input.mjs`):** Pure deterministic offline checker with fail-closed validation (rejects revoked Proxies, Real-Node-20 stripped `DOMException`, `WeakRef`, `FinalizationRegistry`, `URL`, `URLSearchParams`, rejected `Promise`, `-0`, `NaN`, `Infinity`, and `__proto__` with zero `Object.prototype` writes).
3. **Independent Oracle (`src/oracle.mjs`):** Zero shared code with `src/checker.mjs`; exhaustively cross-checks `3456` discrete states with `0` mismatches.

## Quickstart (Offline, Zero Network Calls)

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo
npm test
npm run verify
```

To rebuild `proof/bgp-rpki-rov-route-guard.knolo` and proof artifacts from scratch:

```sh
npm run build
npm run verify
```

## Recorded `knolo receipt verify` and `knolo receipt cite` Output (`@knolo/cli@6.2.14`)

### Full-Policy Search Receipt (`proof/full-policy.receipt.json`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/full-policy.receipt.json --pack proof/bgp-rpki-rov-route-guard.knolo
```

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

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/full-policy.receipt.json --pack proof/bgp-rpki-rov-route-guard.knolo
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

### Separate Partial-Policy Search Receipt (`proof/partial-policy.receipt.json`)

Valid integrity receipt (`limit: 2`), demonstrating receipt-vs-claim separation (`ABSTAIN_INCOMPLETE_POLICY` in Layer 2):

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

## Synthetic Case Evaluation Summary (Layer 2 Offline Checker)

| Case ID | Expected Verdict | Actual Verdict | Layer 1 Receipt OK | Findings |
| --- | --- | --- | --- | ---: |
| `accept-not-found-dual-peer` | `ACCEPT_NOT_FOUND_WITH_DUAL_PEER` | `ACCEPT_NOT_FOUND_WITH_DUAL_PEER` | `True` | 0 |
| `accept-rpki-valid-route` | `ACCEPT_RPKI_VALID_ROUTE` | `ACCEPT_RPKI_VALID_ROUTE` | `True` | 0 |
| `hold-single-peer-not-found` | `HOLD_DUAL_PEER_ATTESTATION_REQUIRED` | `HOLD_DUAL_PEER_ATTESTATION_REQUIRED` | `True` | 1 |
| `negative-incomplete-null-origin-asn` | `ABSTAIN_INCOMPLETE_BGP_UPDATE` | `ABSTAIN_INCOMPLETE_BGP_UPDATE` | `True` | 1 |
| `negative-stale-roa-cache` | `ABSTAIN_STALE_RPKI_ROA_CACHE` | `ABSTAIN_STALE_RPKI_ROA_CACHE` | `True` | 1 |
| `reject-max-length-leak` | `REJECT_MAX_LENGTH_LEAK` | `REJECT_MAX_LENGTH_LEAK` | `True` | 1 |
| `reject-rpki-invalid-asn` | `REJECT_RPKI_INVALID_ASN` | `REJECT_RPKI_INVALID_ASN` | `True` | 1 |

## License, Entrant & AI Disclosure

- **License:** Apache License 2.0 (see [`LICENSE`](LICENSE)).
- **Entrant & Disclosure:** Human entrant `@newgodev` confirms authorship and full rights to contribute all original work in this repository under Apache-2.0 and stands behind this submission. AI coding and verification assistance was used during development and testing; all Knowledge Image builds, receipt verifications, citations, tamper checks, oracle sweeps, and offline checker runs were executed and verified directly.
- **Boundary Statement:** A receipt is an integrity check; it does not prove an external claim is true.
