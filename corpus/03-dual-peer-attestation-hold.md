# Dual-Peer Attestation Hold for RPKI NotFound Routes Policy

POLICY_PACK: knolo-pack-bgp-rpki-rov-route-guard
POLICY_VERSION: 2026.1
RULE_ID: dual-peer-attestation-hold
KEYWORDS: bgp rpki rov route origin policy rule maxlength dualpeer

**NotFound Dual-Peer Attestation Gate**

- `MIN_ATTESTING_PEERS_NOT_FOUND = 2`
- `REQUIRE_IRR_FOR_NOT_FOUND = true`

1. When no covering ROA exists (`roaCoveringFound === false`) and the route passes prefix-length and leak guards, acceptance requires `distinctAttestingPeers >= 2` and `irrRouteObjectVerified === true`.
2. If fewer than two distinct peers attest or IRR verification is false, fail closed with `HOLD_DUAL_PEER_ATTESTATION_REQUIRED`.
3. If both hold, return `ACCEPT_NOT_FOUND_WITH_DUAL_PEER`. Valid RPKI routes return `ACCEPT_RPKI_VALID_ROUTE`.
