# ROA maxLength and BGP Route-Leak Guard Policy

POLICY_PACK: knolo-pack-bgp-rpki-rov-route-guard
POLICY_VERSION: 2026.1
RULE_ID: maxlength-route-leak-guard
KEYWORDS: bgp rpki rov route origin policy rule maxlength dualpeer

**Prefix Specificity and Leak Ceilings**

- `MAX_ALLOWED_IPV4_PREFIX_LEN = 24`

1. If `roaCoveringFound === true` and `prefixLen > roaMaxLen`, the announcement is RPKI `INVALID_LENGTH` and MUST fail closed with `REJECT_MAX_LENGTH_LEAK`.
2. Any announcement more specific than `/24` (`prefixLen > 24`) or flagged with `asPathLeakDetected === true` MUST fail closed with `REJECT_MAX_LENGTH_LEAK`.
