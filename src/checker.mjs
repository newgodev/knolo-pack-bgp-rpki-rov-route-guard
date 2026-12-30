// Layer 2: Deterministic offline BGP RPKI ROV, ROA staleness,
// maxLength route-leak guard, and dual-peer attestation hold checker.
// Apache-2.0.
import { RECEIPT_DISCLAIMER } from './rules.mjs';
import {
  isPlainObjectSafe,
  safeBoolean,
  safeGet,
  safeNonEmptyString,
  safeNonNegInt,
} from './safe-input.mjs';

function failInput(reason) {
  return {
    ok: false,
    verdict: 'INVALID_INPUT_REJECTED',
    findings: [reason],
    disclaimer: RECEIPT_DISCLAIMER,
  };
}

function readNullableString(obj, key) {
  const f = safeGet(obj, key);
  if (!f.ok) return { ok: false, isNull: false, value: null };
  if (f.value === null) return { ok: true, isNull: true, value: null };
  const s = safeNonEmptyString(f.value);
  if (!s.ok) return { ok: false, isNull: false, value: null };
  return { ok: true, isNull: false, value: s.value };
}

function readNullableNonNegInt(obj, key) {
  const f = safeGet(obj, key);
  if (!f.ok) return { ok: false, isNull: false, value: null };
  if (f.value === null) return { ok: true, isNull: true, value: null };
  const n = safeNonNegInt(f.value);
  if (!n.ok) return { ok: false, isNull: false, value: null };
  return { ok: true, isNull: false, value: n.value };
}

export function evaluateBgpCase(assembledPolicy, rawCase) {
  if (!isPlainObjectSafe(assembledPolicy)) return failInput('invalid-policy-object');
  const completeField = safeGet(assembledPolicy, 'complete');
  if (!completeField.ok || typeof completeField.value !== 'boolean') {
    return failInput('invalid-policy-complete-flag');
  }
  if (!completeField.value) {
    return {
      ok: true,
      verdict: 'ABSTAIN_INCOMPLETE_POLICY',
      findings: ['incomplete-cited-policy-chunks'],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }
  const paramsField = safeGet(assembledPolicy, 'params');
  if (!paramsField.ok || !isPlainObjectSafe(paramsField.value)) {
    return failInput('invalid-policy-params');
  }
  const params = paramsField.value;
  const maxAllowedPrefixLen = params.MAX_ALLOWED_IPV4_PREFIX_LEN ?? 24;
  const minPrefixLen = params.MIN_IPV4_PREFIX_LEN ?? 8;
  const maxHostLen = params.MAX_IPV4_HOST_LEN ?? 32;
  const maxRoaCacheAge = params.MAX_ROA_CACHE_AGE_MIN ?? 45;
  const minPeers = params.MIN_ATTESTING_PEERS_NOT_FOUND ?? 2;

  if (!isPlainObjectSafe(rawCase)) return failInput('case-not-plain-object');

  const caseIdF = safeGet(rawCase, 'caseId');
  const caseId = safeNonEmptyString(caseIdF.value);
  if (!caseIdF.ok || !caseId.ok) return failInput('invalid-caseId');

  const prefix = readNullableString(rawCase, 'prefix');
  if (!prefix.ok) return failInput('invalid-prefix');

  const originAsn = readNullableNonNegInt(rawCase, 'originAsn');
  if (!originAsn.ok) return failInput('invalid-originAsn');

  const prefixLen = readNullableNonNegInt(rawCase, 'prefixLen');
  if (!prefixLen.ok) return failInput('invalid-prefixLen');

  const roaFoundF = safeGet(rawCase, 'roaCoveringFound');
  const roaFound = safeBoolean(roaFoundF.value);
  if (!roaFoundF.ok || !roaFound.ok) return failInput('invalid-roaCoveringFound');

  const roaAsn = readNullableNonNegInt(rawCase, 'roaAsn');
  if (!roaAsn.ok) return failInput('invalid-roaAsn');

  const roaMaxLen = readNullableNonNegInt(rawCase, 'roaMaxLen');
  if (!roaMaxLen.ok) return failInput('invalid-roaMaxLen');

  const cacheAge = readNullableNonNegInt(rawCase, 'roaCacheAgeMin');
  if (!cacheAge.ok) return failInput('invalid-roaCacheAgeMin');

  const leakF = safeGet(rawCase, 'asPathLeakDetected');
  const leak = safeBoolean(leakF.value);
  if (!leakF.ok || !leak.ok) return failInput('invalid-asPathLeakDetected');

  const peersF = safeGet(rawCase, 'distinctAttestingPeers');
  const peers = safeNonNegInt(peersF.value);
  if (!peersF.ok || !peers.ok) return failInput('invalid-distinctAttestingPeers');

  const irrF = safeGet(rawCase, 'irrRouteObjectVerified');
  const irr = safeBoolean(irrF.value);
  if (!irrF.ok || !irr.ok) return failInput('invalid-irrRouteObjectVerified');

  if (
    prefix.isNull ||
    originAsn.isNull ||
    prefixLen.isNull ||
    cacheAge.isNull ||
    (roaFound.value && (roaAsn.isNull || roaMaxLen.isNull))
  ) {
    return {
      ok: true,
      verdict: 'ABSTAIN_INCOMPLETE_BGP_UPDATE',
      findings: ['incomplete-bgp-or-roa-record'],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }

  if (
    prefixLen.value < minPrefixLen ||
    prefixLen.value > maxHostLen ||
    (roaFound.value && (roaMaxLen.value < minPrefixLen || roaMaxLen.value > maxHostLen))
  ) {
    return {
      ok: true,
      verdict: 'ABSTAIN_AMBIGUOUS_PREFIX_SPEC',
      findings: [`prefix-length-out-of-bounds:/${prefixLen.value}`],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }

  if (cacheAge.value > maxRoaCacheAge) {
    return {
      ok: true,
      verdict: 'ABSTAIN_STALE_RPKI_ROA_CACHE',
      findings: [`stale-roa-cache:${cacheAge.value}min`],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }

  if (roaFound.value && originAsn.value !== roaAsn.value) {
    return {
      ok: true,
      verdict: 'REJECT_RPKI_INVALID_ASN',
      findings: [`origin-asn-mismatch:${originAsn.value}!=${roaAsn.value}`],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }

  if (
    leak.value ||
    prefixLen.value > maxAllowedPrefixLen ||
    (roaFound.value && prefixLen.value > roaMaxLen.value)
  ) {
    return {
      ok: true,
      verdict: 'REJECT_MAX_LENGTH_LEAK',
      findings: [`max-length-or-leak:len=${prefixLen.value}:leak=${leak.value}`],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }

  if (!roaFound.value) {
    if (peers.value < minPeers || !irr.value) {
      return {
        ok: true,
        verdict: 'HOLD_DUAL_PEER_ATTESTATION_REQUIRED',
        findings: [`not-found-needs-dual-peer:peers=${peers.value}:irr=${irr.value}`],
        disclaimer: RECEIPT_DISCLAIMER,
      };
    }
    return {
      ok: true,
      verdict: 'ACCEPT_NOT_FOUND_WITH_DUAL_PEER',
      findings: [],
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }

  return {
    ok: true,
    verdict: 'ACCEPT_RPKI_VALID_ROUTE',
    findings: [],
    disclaimer: RECEIPT_DISCLAIMER,
  };
}

export function combineIntegrityAndDecision(integrityLayer, decisionLayer) {
  if (!integrityLayer || integrityLayer.ok !== true) {
    return {
      finalVerdict: 'INTEGRITY_REJECTED',
      integrityOk: false,
      decisionVerdict: decisionLayer?.verdict ?? null,
      disclaimer: RECEIPT_DISCLAIMER,
    };
  }
  return {
    finalVerdict: decisionLayer.verdict,
    integrityOk: true,
    decisionVerdict: decisionLayer.verdict,
    disclaimer: RECEIPT_DISCLAIMER,
  };
}
