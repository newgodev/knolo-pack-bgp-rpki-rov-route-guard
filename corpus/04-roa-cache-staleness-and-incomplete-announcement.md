# RPKI ROA Cache Staleness and Incomplete BGP Update Policy

POLICY_PACK: knolo-pack-bgp-rpki-rov-route-guard
POLICY_VERSION: 2026.1
RULE_ID: roa-staleness-incomplete-bgp
KEYWORDS: bgp rpki rov route origin policy rule stale incomplete

**RTR Cache Freshness and Prefix Bounds**

- `MAX_ROA_CACHE_AGE_MIN = 45`
- `MIN_IPV4_PREFIX_LEN = 8`
- `MAX_IPV4_HOST_LEN = 32`

1. If any of `prefix`, `originAsn`, `prefixLen`, `roaCacheAgeMin` is `null` (or `roaAsn`/`roaMaxLen` is `null` while `roaCoveringFound === true`), fail closed with `ABSTAIN_INCOMPLETE_BGP_UPDATE`.
2. If `prefixLen < 8` or `prefixLen > 32` (or `roaCoveringFound === true` and `roaMaxLen < 8` or `roaMaxLen > 32`), fail closed with `ABSTAIN_AMBIGUOUS_PREFIX_SPEC`.
3. If `roaCacheAgeMin > 45`, fail closed with `ABSTAIN_STALE_RPKI_ROA_CACHE`.
