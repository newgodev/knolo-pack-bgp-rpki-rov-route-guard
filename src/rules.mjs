// Policy rule chunk parser and constants for knolo-pack-bgp-rpki-rov-route-guard.
// Apache-2.0.
import { createHash } from 'node:crypto';

export const PACK_SLUG = 'bgp-rpki-rov-route-guard';
export const CANONICAL_QUERY = 'bgp rpki rov route origin policy rule';
export const PARTIAL_QUERY = 'maxlength dualpeer';
export const RECEIPT_DISCLAIMER =
  'A receipt is an integrity check; it does not prove an external claim is true.';

export const REQUIRED_RULE_IDS = [
  'dual-peer-attestation-hold',
  'maxlength-route-leak-guard',
  'precedence-receipt-boundary',
  'roa-staleness-incomplete-bgp',
  'rpki-rov-origin-validation',
];

export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function parseRuleChunk(text) {
  const ruleMatch = /^RULE_ID:\s*([a-z0-9-]+)\s*$/m.exec(text);
  if (!ruleMatch) throw new Error('Missing RULE_ID header in policy chunk.');
  const ruleId = ruleMatch[1];
  const params = Object.create(null);
  const paramRe = /`([A-Z0-9_]+)\s*=\s*([^`]+)`/g;
  let m;
  while ((m = paramRe.exec(text)) !== null) {
    const key = m[1];
    const raw = m[2].trim();
    if (raw === 'true') params[key] = true;
    else if (raw === 'false') params[key] = false;
    else if (/^\d+$/.test(raw)) params[key] = Number(raw);
    else params[key] = raw;
  }
  return { ruleId, params };
}

export function assemblePolicyFromChunks(chunkTexts) {
  const byRule = new Map();
  const merged = Object.create(null);
  for (const text of chunkTexts ?? []) {
    const parsed = parseRuleChunk(text);
    byRule.set(parsed.ruleId, parsed);
    for (const [k, v] of Object.entries(parsed.params)) {
      merged[k] = v;
    }
  }
  const retrievedRuleIds = [...byRule.keys()].sort();
  const missingRuleIds = REQUIRED_RULE_IDS.filter((id) => !byRule.has(id));
  return {
    complete: missingRuleIds.length === 0,
    retrievedRuleIds,
    missingRuleIds,
    params: merged,
  };
}
