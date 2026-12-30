// Independent BGP RPKI ROV & route-leak guard specification oracle.
// Shares zero code with src/checker.mjs.
// Apache-2.0.
import assert from 'node:assert/strict';

export function oracleVerdict(spec) {
  if (
    spec.prefix === null ||
    spec.originAsn === null ||
    spec.prefixLen === null ||
    spec.roaCacheAgeMin === null ||
    (spec.roaCoveringFound && (spec.roaAsn === null || spec.roaMaxLen === null))
  ) {
    return 'ABSTAIN_INCOMPLETE_BGP_UPDATE';
  }
  if (
    spec.prefixLen < 8 ||
    spec.prefixLen > 32 ||
    (spec.roaCoveringFound && (spec.roaMaxLen < 8 || spec.roaMaxLen > 32))
  ) {
    return 'ABSTAIN_AMBIGUOUS_PREFIX_SPEC';
  }
  if (spec.roaCacheAgeMin > 45) {
    return 'ABSTAIN_STALE_RPKI_ROA_CACHE';
  }
  if (spec.roaCoveringFound && spec.originAsn !== spec.roaAsn) {
    return 'REJECT_RPKI_INVALID_ASN';
  }
  if (
    spec.asPathLeakDetected ||
    spec.prefixLen > 24 ||
    (spec.roaCoveringFound && spec.prefixLen > spec.roaMaxLen)
  ) {
    return 'REJECT_MAX_LENGTH_LEAK';
  }
  if (!spec.roaCoveringFound) {
    if (spec.distinctAttestingPeers < 2 || !spec.irrRouteObjectVerified) {
      return 'HOLD_DUAL_PEER_ATTESTATION_REQUIRED';
    }
    return 'ACCEPT_NOT_FOUND_WITH_DUAL_PEER';
  }
  return 'ACCEPT_RPKI_VALID_ROUTE';
}

export function runExhaustiveOracle(assembledPolicy, evaluateFn) {
  let checked = 0;
  let mismatches = 0;
  const verdictsSeen = new Set();

  const roaModes = [
    { found: true, roaAsn: 64512 },
    { found: true, roaAsn: 64599 },
    { found: false, roaAsn: null },
  ];
  const prefixLens = [7, 22, 24, 25];
  const roaMaxLens = [20, 22, 24, 33];
  const leakOpts = [false, true];
  const peerCounts = [0, 1, 2];
  const irrOpts = [false, true];
  const cacheAges = [20, 45, 46];
  const originAsns = [64512, null];

  // 3 * 4 * 4 * 2 * 3 * 2 * 3 * 2 = 3,456 states
  for (const rm of roaModes) {
    for (const pLen of prefixLens) {
      for (const maxLen of roaMaxLens) {
        for (const leak of leakOpts) {
          for (const peers of peerCounts) {
            for (const irr of irrOpts) {
              for (const age of cacheAges) {
                for (const oAsn of originAsns) {
                  const tc = {
                    caseId: `bgp-o-${checked}`,
                    prefix: '198.51.100.0',
                    originAsn: oAsn,
                    prefixLen: pLen,
                    roaCoveringFound: rm.found,
                    roaAsn: rm.roaAsn,
                    roaMaxLen: rm.found ? maxLen : null,
                    roaCacheAgeMin: age,
                    asPathLeakDetected: leak,
                    distinctAttestingPeers: peers,
                    irrRouteObjectVerified: irr,
                  };
                  const expected = oracleVerdict(tc);
                  const actual = evaluateFn(assembledPolicy, tc).verdict;
                  verdictsSeen.add(actual);
                  if (actual !== expected) mismatches += 1;
                  checked += 1;
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(mismatches, 0, `Oracle found ${mismatches} mismatch(es) across ${checked} states`);
  assert.equal(verdictsSeen.size, 8, `Expected all 8 runtime verdicts exercised, got ${verdictsSeen.size}`);
  return { statesChecked: checked, mismatches, distinctVerdicts: verdictsSeen.size };
}
