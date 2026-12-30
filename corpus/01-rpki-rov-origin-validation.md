# BGP Route Origin Validation (RFC 6811) Policy

POLICY_PACK: knolo-pack-bgp-rpki-rov-route-guard
POLICY_VERSION: 2026.1
RULE_ID: rpki-rov-origin-validation
KEYWORDS: bgp rpki rov route origin policy rule roa invalid

**RPKI Origin ASN Verification**

- `DROP_RPKI_INVALID_ASN = true`

1. When a covering Route Origin Authorization exists (`roaCoveringFound === true`), the announced `originAsn` MUST equal `roaAsn`.
2. If `roaCoveringFound === true` and `originAsn !== roaAsn`, the announcement is `INVALID_ASN` and MUST fail closed with `REJECT_RPKI_INVALID_ASN`.
