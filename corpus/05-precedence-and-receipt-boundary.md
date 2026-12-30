# Precedence Order and Receipt Verification Boundary

POLICY_PACK: knolo-pack-bgp-rpki-rov-route-guard
POLICY_VERSION: 2026.1
RULE_ID: precedence-receipt-boundary
KEYWORDS: bgp rpki rov route origin policy rule precedence receipt

**Deterministic Decision Precedence**

1. `ABSTAIN_INCOMPLETE_POLICY` (receipt cited fewer than all 5 rule chunks)
2. `ABSTAIN_INCOMPLETE_BGP_UPDATE`
3. `ABSTAIN_AMBIGUOUS_PREFIX_SPEC`
4. `ABSTAIN_STALE_RPKI_ROA_CACHE`
5. `REJECT_RPKI_INVALID_ASN`
6. `REJECT_MAX_LENGTH_LEAK`
7. `HOLD_DUAL_PEER_ATTESTATION_REQUIRED`
8. `ACCEPT_NOT_FOUND_WITH_DUAL_PEER`
9. `ACCEPT_RPKI_VALID_ROUTE`

**Receipt vs. Claim Boundary**

A receipt is an integrity check; it does not prove an external claim is true.
