"use strict";
exports.id = 570;
exports.ids = [570];
exports.modules = {

/***/ 1044:
/***/ ((__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) => {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   MI: () => (/* binding */ noticeSigningPayload),
/* harmony export */   aK: () => (/* binding */ declarationSigningPayload)
/* harmony export */ });
/* unused harmony exports CanonicalError, CHALLENGE_DOMAIN, REVOCATION_DOMAIN, ATTESTATION_DOMAIN, ATTESTATION_WITHDRAWAL_DOMAIN, NOTICE_DOMAIN, challengePayload, revocationPayload, attestationSigningPayload, attestationWithdrawalPayload, canonicalJson, DECLARATION_SIGNING_DOMAIN */
/**
 * provenance-protocol — canonical form for signing declarations
 *
 * Spec 0.1 signed only "<provenance_id>:<public_key>", so a signature proved
 * key control but left the rest of the declaration unprotected: a constraint
 * could be deleted and the signature would still verify. Spec 0.2 signs the
 * whole declaration, which needs one canonical serialisation that every
 * implementation agrees on byte for byte.
 *
 * Canonicalisation applies to the PARSED value, not the file's bytes. Comments,
 * indentation, quoting style and key order therefore do not affect the
 * signature — a declaration can be reformatted without re-signing, which is
 * what anyone would expect.
 *
 * Rules:
 *   - JSON Canonicalization Scheme (JCS, RFC 8785): object keys sorted by
 *     UTF-16 code units, recursively — which is what Array.prototype.sort()
 *     does by default — and strings/numbers serialised as JSON.stringify does
 *   - no insignificant whitespace
 *   - `identity.signature` removed before signing (it cannot cover itself)
 *   - only JSON-representable values; anything else throws rather than being
 *     silently coerced into an ambiguous signature
 */

/** Thrown when a declaration contains something that cannot be canonicalised. */
class CanonicalError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CanonicalError';
  }
}

const DOMAIN = 'provenance-declaration-v1';

/**
 * Every distinct thing an agent key signs gets its own prefix, so a signature
 * obtained for one purpose can never be presented as another.
 *
 * This is not theoretical. Spec 0.1 signed a challenge as "<id>:<nonce>" and a
 * revocation as "<id>:REVOKE" — the same payload with a chosen nonce. Any
 * publicly reachable endpoint that signs a caller-supplied nonce therefore
 * hands out valid revocation signatures for its own key, letting a stranger
 * revoke the agent. A key lifted into the nonce likewise reproduces the 0.1
 * declaration payload.
 *
 * The separated forms below cannot be confused with each other whatever the
 * caller supplies.
 */
const CHALLENGE_DOMAIN = 'provenance-challenge-v1';
const REVOCATION_DOMAIN = 'provenance-revocation-v1';

const ATTESTATION_DOMAIN = 'provenance-attestation-v1';
const ATTESTATION_WITHDRAWAL_DOMAIN = 'provenance-attestation-withdrawal-v1';
const NOTICE_DOMAIN = 'provenance-notice-v1';

/** Payload for proving live control of a key. Nonce must be single-use. */
function challengePayload(provenanceId, nonce) {
  if (typeof provenanceId !== 'string' || provenanceId.length === 0) {
    throw new CanonicalError('provenanceId is required');
  }
  if (typeof nonce !== 'string' || nonce.length === 0) {
    throw new CanonicalError('nonce is required');
  }
  return `${CHALLENGE_DOMAIN}:${provenanceId}:${nonce}`;
}

/** Payload for revoking a provenance id. Carries no caller-supplied input. */
function revocationPayload(provenanceId) {
  if (typeof provenanceId !== 'string' || provenanceId.length === 0) {
    throw new CanonicalError('provenanceId is required');
  }
  return `${REVOCATION_DOMAIN}:${provenanceId}`;
}

function canonicalValue(value, path = '$') {
  if (value === null) return 'null';

  const type = typeof value;

  if (type === 'string') return JSON.stringify(value);
  if (type === 'boolean') return value ? 'true' : 'false';
  if (type === 'number') {
    if (!Number.isFinite(value)) {
      throw new CanonicalError(`${path}: non-finite numbers cannot be signed`);
    }
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map((item, i) => canonicalValue(item, `${path}[${i}]`)).join(',')}]`;
  }

  if (type === 'object') {
    // A YAML parser may produce Dates, Maps, Buffers and so on. Signing those
    // would depend on whichever serialisation happened to be used, so refuse.
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
      throw new CanonicalError(
        `${path}: only plain objects can be signed (got ${value.constructor?.name ?? 'unknown type'}) — quote the value as a string`
      );
    }
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    const parts = keys.map(
      (k) => `${JSON.stringify(k)}:${canonicalValue(value[k], `${path}.${k}`)}`
    );
    return `{${parts.join(',')}}`;
  }

  throw new CanonicalError(`${path}: values of type ${type} cannot be signed`);
}

/**
 * The exact string a spec-0.2 declaration signature is computed over.
 *
 * Domain-separated so a declaration signature can never be replayed as a
 * signature over some other kind of message.
 *
 * @param {object} declaration  Parsed declaration (its identity.signature is ignored)
 * @returns {string}
 */
function declarationSigningPayload(declaration) {
  if (declaration === null || typeof declaration !== 'object' || Array.isArray(declaration)) {
    throw new CanonicalError('Declaration must be a parsed object');
  }

  const { identity, ...rest } = declaration;
  const covered = { ...rest };

  if (identity !== undefined) {
    if (identity === null || typeof identity !== 'object' || Array.isArray(identity)) {
      throw new CanonicalError('$.identity must be an object when present');
    }
    // public_key and algorithm ARE covered; only the signature is excluded.
    const { signature: _excluded, ...identityRest } = identity;
    covered.identity = identityRest;
  }

  return `${DOMAIN}:${canonicalValue(covered)}`;
}

/**
 * The exact string an attestation signature is computed over: the canonical
 * form of the whole attestation with its own `signature` removed.
 *
 * Its own prefix means an attestation signature can never be passed off as a
 * declaration, a challenge or a revocation signed by the same key — an issuer
 * is usually also an agent with a declaration of its own.
 *
 * @param {object} attestation
 * @returns {string}
 */
function attestationSigningPayload(attestation) {
  if (attestation === null || typeof attestation !== 'object' || Array.isArray(attestation)) {
    throw new CanonicalError('Attestation must be a parsed object');
  }
  const { signature: _excluded, ...covered } = attestation;
  return `${ATTESTATION_DOMAIN}:${canonicalValue(covered)}`;
}

/**
 * Payload an issuer signs to withdraw one of its own attestations before it
 * expires. Carries nothing but the two identifiers.
 */
function attestationWithdrawalPayload(issuerId, attestationId) {
  if (typeof issuerId !== 'string' || issuerId.length === 0) {
    throw new CanonicalError('issuerId is required');
  }
  if (typeof attestationId !== 'string' || attestationId.length === 0) {
    throw new CanonicalError('attestationId is required');
  }
  // Canonical JSON rather than a colon-joined string: identifiers contain
  // colons, and "a:b" + "c" must not sign the same bytes as "a" + "b:c".
  return `${ATTESTATION_WITHDRAWAL_DOMAIN}:${canonicalValue({ attestation_id: attestationId, issuer: issuerId })}`;
}

/**
 * The exact string a notice signature is computed over: the canonical form of
 * the whole notice with its own `signature` removed.
 *
 * A notice is what an agent's operator says about the agent, signed with the
 * agent's own key — the counterpart of an attestation, which a third party
 * signs. Its own prefix keeps it from being passed off as either.
 *
 * @param {object} notice
 * @returns {string}
 */
function noticeSigningPayload(notice) {
  if (notice === null || typeof notice !== 'object' || Array.isArray(notice)) {
    throw new CanonicalError('Notice must be a parsed object');
  }
  const { signature: _excluded, ...covered } = notice;
  return `${NOTICE_DOMAIN}:${canonicalValue(covered)}`;
}

/**
 * Canonical JSON (JCS, RFC 8785) of any plain value: keys sorted by UTF-16 code
 * units at every depth, no insignificant whitespace. The building block the signing payloads use,
 * exported for protocols layered on this one that need the same guarantee.
 *
 * @param {unknown} value
 * @returns {string}
 */
function canonicalJson(value) {
  return canonicalValue(value);
}




/***/ }),

/***/ 5570:
/***/ ((__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) => {


// EXPORTS
__webpack_require__.d(__webpack_exports__, {
  checkLocation: () => (/* binding */ checkLocation),
  declarationDigest: () => (/* binding */ declarationDigest),
  keyFingerprint: () => (/* binding */ keyFingerprint),
  verifyDeclaration: () => (/* binding */ verifyDeclaration)
});

// UNUSED EXPORTS: checkDecisionBasis, checkDeclaration, checkInteropLinks, checkPins, locateDeclaration, locateIndex, openDeliveredDeclaration, parseProvenanceId, readIndex, verifyAgentChallenge, verifyAgentRevocation, verifyAttestation, verifyAttestationWithdrawal, verifyChallenge, verifyNotice, verifyRevocation

;// CONCATENATED MODULE: ./node_modules/provenance-protocol/src/compare.js
/**
 * provenance-protocol — compare two states of a declaration
 *
 * Lists what changed between two parsed declarations, field by field, and
 * classifies each change as weakening, strengthening or neutral for someone
 * relying on the agent. Deterministic, offline, dependency-free: any two
 * watchers given the same declarations report the same changes.
 *
 *   import { compareDeclarations } from 'provenance-protocol';
 *   const changes = compareDeclarations(before, after);
 *   changes.filter((c) => c.direction === 'weakened');
 *
 * The rules are in SPEC.md, "Comparing declarations".
 */

const TRAINING_ORDER = (/* unused pure expression or super */ null && (['none', 'opt_in', 'opt_out', 'yes']));
const IGNORED = new Set(['identity.signature']);

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function same(a, b) {
  return JSON.stringify(canon(a)) === JSON.stringify(canon(b));
}

function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (isObject(v)) return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])]));
  return v;
}

/** Approximate length of an ISO 8601 duration in days, or null. */
function durationDays(value) {
  if (value === 'none') return 0;
  if (typeof value !== 'string') return null;
  const m = /^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(value);
  if (!m || value === 'P' || value.endsWith('T')) return null;
  const [, y, mo, w, d, h, mi, s] = m.map((x) => Number(x ?? 0));
  return y * 365 + mo * 30 + w * 7 + d + h / 24 + mi / 1440 + s / 86400;
}

// Keys that identify an item in a list of objects, so an edited entry reads
// as "modified" rather than as one removal plus one addition.
const LIST_KEYS = {
  subprocessors: (x) => x?.name,
  dependencies: (x) => x?.provenance_id ?? x?.url,
  limits: (x) => (x?.applies_to && x?.unit ? `${x.applies_to}|${x.unit}|${x.per ?? ''}` : undefined),
  certifications: (x) => x?.standard,
  delegates: (x) => x?.provenance_id,
  skills: (x) => x?.id,
};

// Direction for list items being added or removed, by field.
//   'more-is-weaker'  adding weakens (more power, more parties, more data)
//   'more-is-stronger' adding strengthens (more promises, more checks)
const LIST_DIRECTION = {
  constraints: 'more-is-stronger',
  capabilities: 'more-is-weaker',
  'data.categories': 'more-is-weaker',
  'data.regions': 'more-is-weaker',
  subprocessors: 'more-is-weaker',
  dependencies: 'more-is-weaker',
  delegates: 'more-is-weaker',
  skills: 'more-is-weaker',
  'oversight.approval_required': 'more-is-stronger',
  limits: 'more-is-stronger',
  certifications: 'more-is-stronger',
};

// Removing a region or a dependency narrows exposure but promises nothing, so
// it is recorded as neutral rather than as a strengthening.
const REMOVAL_NEUTRAL = new Set(['data.regions', 'dependencies']);

function listDirection(field, change) {
  const rule = LIST_DIRECTION[field];
  if (!rule) return 'neutral';
  if (change === 'removed' && REMOVAL_NEUTRAL.has(field)) return 'neutral';
  const adding = change === 'added';
  return (rule === 'more-is-weaker') === adding ? 'weakened' : 'strengthened';
}

function scalarDirection(field, from, to) {
  switch (field) {
    case 'data.retention': {
      const a = durationDays(from), b = durationDays(to);
      if (a === null || b === null) return 'neutral';
      return b > a ? 'weakened' : b < a ? 'strengthened' : 'neutral';
    }
    case 'data.training_use': {
      const a = TRAINING_ORDER.indexOf(from), b = TRAINING_ORDER.indexOf(to);
      if (a < 0 || b < 0) return 'neutral';
      return b > a ? 'weakened' : b < a ? 'strengthened' : 'neutral';
    }
    case 'oversight.pausable_by_customer':
      return from === true && to !== true ? 'weakened' : to === true && from !== true ? 'strengthened' : 'neutral';
    case 'changes.notice_period': {
      const a = durationDays(from) ?? 0, b = durationDays(to) ?? 0;
      return b < a ? 'weakened' : b > a ? 'strengthened' : 'neutral';
    }
    case 'identity.public_key':
    case 'provenance_id':
      // Not a promise changing, but everything rests on it: a changed key is a
      // rotation or an impostor until a rotation notice says which.
      return 'weakened';
    default:
      return 'neutral';
  }
}

function limitDirection(from, to) {
  if (typeof from?.max === 'number' && typeof to?.max === 'number') {
    return to.max > from.max ? 'weakened' : to.max < from.max ? 'strengthened' : 'neutral';
  }
  return 'neutral';
}

// A dependency losing its pin is looser than before; gaining one is tighter;
// moving a pin to another version is normal, and reported, but neutral.
function pinDirection(from, to) {
  const had = from?.pin && typeof from.pin === 'object', has = to?.pin && typeof to.pin === 'object';
  return had && !has ? 'weakened' : !had && has ? 'strengthened' : 'neutral';
}

function subprocessorDirection(from, to) {
  const before = new Set([...(from?.regions ?? []), ...(from?.data_categories ?? [])]);
  const after = [...(to?.regions ?? []), ...(to?.data_categories ?? [])];
  return after.some((x) => !before.has(x)) ? 'weakened' : 'neutral';
}

function compareLists(field, a = [], b = [], out) {
  const keyOf = LIST_KEYS[field];
  if (keyOf && [...a, ...b].every((x) => isObject(x) && keyOf(x) !== undefined)) {
    const before = new Map(a.map((x) => [keyOf(x), x]));
    const after = new Map(b.map((x) => [keyOf(x), x]));
    for (const [k, x] of before) {
      if (!after.has(k)) out.push({ field, change: 'removed', value: x, direction: listDirection(field, 'removed') });
    }
    for (const [k, x] of after) {
      if (!before.has(k)) {
        out.push({ field, change: 'added', value: x, direction: listDirection(field, 'added') });
      } else if (!same(before.get(k), x)) {
        const direction =
          field === 'limits' ? limitDirection(before.get(k), x)
          : field === 'subprocessors' ? subprocessorDirection(before.get(k), x)
          : field === 'dependencies' ? pinDirection(before.get(k), x)
          : 'neutral';
        out.push({ field, change: 'modified', from: before.get(k), to: x, direction });
      }
    }
    return;
  }

  const before = a.map((x) => JSON.stringify(canon(x)));
  const after = b.map((x) => JSON.stringify(canon(x)));
  a.forEach((x, i) => {
    // Every region withdrawn at once leaves where data goes unstated: a weakening, not a narrowing.
    const withdrawn = field === 'data.regions' && after.length === 0;
    if (!after.includes(before[i])) out.push({ field, change: 'removed', value: x, direction: withdrawn ? 'weakened' : listDirection(field, 'removed') });
  });
  b.forEach((x, i) => {
    if (!before.includes(after[i])) out.push({ field, change: 'added', value: x, direction: listDirection(field, 'added') });
  });
}

function walk(path, a, b, out) {
  if (IGNORED.has(path) || same(a, b)) return;

  if (Array.isArray(a) || Array.isArray(b)) {
    if ((a === undefined || Array.isArray(a)) && (b === undefined || Array.isArray(b))) {
      compareLists(path, a ?? [], b ?? [], out);
      return;
    }
  }

  if ((a === undefined || isObject(a)) && (b === undefined || isObject(b)) && (isObject(a) || isObject(b))) {
    const keys = new Set([...Object.keys(a ?? {}), ...Object.keys(b ?? {})]);
    for (const k of [...keys].sort()) walk(path ? `${path}.${k}` : k, a?.[k], b?.[k], out);
    return;
  }

  if (a === undefined) {
    out.push({ field: path, change: 'added', value: b, direction: addedScalarDirection(path, b) });
  } else if (b === undefined) {
    out.push({ field: path, change: 'removed', value: a, direction: removedScalarDirection(path, a) });
  } else {
    out.push({ field: path, change: 'modified', from: a, to: b, direction: scalarDirection(path, a, b) });
  }
}

// A commitment that disappears entirely is a weakening — what was promised is
// now unknown — and one that appears is a strengthening. Everything else added
// or removed as a whole is neutral.
function removedScalarDirection(path, value) {
  if (path === 'changes.notice_period' || (path === 'oversight.pausable_by_customer' && value === true)) return 'weakened';
  // Any stated limit on training or retention, withdrawn, leaves the customer with no promise at all.
  if (path === 'data.training_use' && value !== 'yes') return 'weakened';
  if (path === 'data.retention') return 'weakened';
  if (path === 'identity.public_key' || path === 'provenance_id') return 'weakened';
  return 'neutral';
}

function addedScalarDirection(path, value) {
  if (path === 'changes.notice_period' || (path === 'oversight.pausable_by_customer' && value === true)) return 'strengthened';
  if (path === 'data.training_use' && value !== 'yes') return 'strengthened';
  if (path === 'data.retention') return 'strengthened';
  return 'neutral';
}

function announced(change, before) {
  const pending = before?.changes?.pending;
  if (!Array.isArray(pending)) return false;
  return pending.some(
    (p) =>
      p?.field === change.field &&
      p?.change === change.change &&
      (p.value === undefined || same(p.value, change.value ?? change.to))
  );
}

/**
 * Every difference between two parsed declarations.
 *
 * Each change is { field, change, value | from/to, direction, announced }:
 *   field      dotted path, e.g. 'constraints' or 'data.retention'
 *   change     'added' | 'removed' | 'modified'
 *   direction  'weakened' | 'strengthened' | 'neutral' — for someone relying on the agent
 *   announced  true when `before.changes.pending` listed it in advance
 *
 * The signature is ignored: it changes whenever anything else does. The
 * `changes.pending` list itself is compared like any other field.
 *
 * @param {object} before
 * @param {object} after
 * @returns {Array<object>}
 */
function compare_compareDeclarations(before, after) {
  if (!isObject(before) || !isObject(after)) throw new TypeError('Both declarations must be parsed objects');
  const out = [];
  walk('', before, after, out);
  return out.map((c) => ({ ...c, announced: c.direction === 'weakened' ? announced(c, before) : false }));
}

// EXTERNAL MODULE: ./node_modules/provenance-protocol/src/canonical.js
var canonical = __webpack_require__(1044);
;// CONCATENATED MODULE: ./node_modules/provenance-protocol/src/verify.js
/**
 * provenance-protocol — offline verification
 *
 * Verifies a PROVENANCE.yml declaration without contacting any service.
 * No network, no account, no API key. See SPEC.md § Signing and Verification.
 *
 *   import { verifyDeclaration } from 'provenance-protocol/verify';
 *
 *   const result = await verifyDeclaration(parsedYaml, {
 *     retrievedFrom: 'https://github.com/alice/research-assistant',
 *   });
 *
 * Declarations are YAML. Parse them with whatever library you already use and
 * pass the resulting object — this module stays dependency-free on purpose.
 *
 * Uses the Web Crypto API (crypto.subtle): all modern browsers, Node 18+.
 */




/** Signature algorithm. Ed25519 in every spec version so far. */
const ALGORITHM = 'ed25519';

/**
 * Which spec versions this module knows how to verify a signature for, and what
 * the signature covers in each.
 *
 *   0.1 — signs "<provenance_id>:<public_key>". Proves key control under that
 *         identity. Does NOT cover the rest of the declaration: a constraint can
 *         be deleted and the signature still verifies.
 *   0.2 — signs the canonical form of the whole declaration. Any change to any
 *         field breaks it.
 */
const SIGNATURE_COVERAGE = { '0.1': 'identity', '0.2': 'declaration', '0.3': 'declaration' };

function subtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('Web Crypto API (crypto.subtle) not available');
  return s;
}

function fromBase64(value) {
  if (typeof value !== 'string' || value.length === 0) throw new Error('not base64');
  // atob is available in browsers and Node 18+; avoids depending on Buffer.
  const binary = atob(value.replace(/\s+/g, ''));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function verifyEd25519(publicKeyBase64, signatureBase64, message) {
  const key = await subtle().importKey(
    'spki',
    fromBase64(publicKeyBase64),
    { name: 'Ed25519' },
    false,
    ['verify']
  );
  return subtle().verify(
    'Ed25519',
    key,
    fromBase64(signatureBase64),
    new TextEncoder().encode(message)
  );
}

/**
 * SHA-256 of the raw public key bytes, hex encoded.
 *
 * Use it to detect key rotation: store the fingerprint you saw for a
 * provenance_id, and treat a different one later as a material change rather
 * than a silent update. See SPEC.md § Signing and Verification (Continuity).
 *
 * @param {string} publicKeyBase64  Base64 SPKI DER Ed25519 public key
 * @returns {Promise<string>}
 */
async function keyFingerprint(publicKeyBase64) {
  const digest = await subtle().digest('SHA-256', fromBase64(publicKeyBase64));
  return toHex(new Uint8Array(digest));
}

/**
 * Where a declaration claims to live, parsed out of its provenance_id.
 *
 * @param {string} provenanceId  e.g. 'provenance:github:alice/agent'
 * @returns {{ platform: string, path: string } | null}
 */
function parseProvenanceId(provenanceId) {
  if (typeof provenanceId !== 'string') return null;
  const match = /^provenance:([a-z0-9-]+):(.+)$/i.exec(provenanceId.trim());
  if (!match) return null;
  return { platform: match[1].toLowerCase(), path: match[2] };
}

/**
 * Where, on each platform's own hosts, the owner/name that an id names must
 * sit in a URL's path — exactly there, never anywhere else in the path. A
 * function returns the identity segments a URL carries, or null if the URL is
 * not one this platform serves declarations from.
 */
const seg = (u) => u.pathname.split('/').filter(Boolean).map((x) => decodeURIComponent(x).toLowerCase());
const PLATFORM_HOSTS = [
  // github.com/<owner>/<repo>/…, raw.githubusercontent.com/<owner>/<repo>/<ref>/…, api.github.com/repos/<owner>/<repo>/…
  [/^(www\.)?github\.com$/i, 'github', (u) => seg(u).slice(0, 2)],
  [/^raw\.githubusercontent\.com$/i, 'github', (u) => seg(u).slice(0, 2)],
  [/^api\.github\.com$/i, 'github', (u) => (seg(u)[0] === 'repos' ? seg(u).slice(1, 3) : null)],
  // huggingface.co/<owner>/<repo>, or /spaces|datasets|models/<owner>/<repo>
  [/^(www\.)?huggingface\.co$/i, 'huggingface', (u) => (['spaces', 'datasets', 'models'].includes(seg(u)[0]) ? seg(u).slice(1, 3) : seg(u).slice(0, 2))],
  // www.npmjs.com/package/<name> or /package/@scope/<name>; registry.npmjs.org/<name> or /@scope/<name> (or %2f-encoded)
  [/^(www\.)?npmjs\.com$/i, 'npm', (u) => { const s = seg(u); if (s[0] !== 'package') return null; return s[1]?.startsWith('@') ? (s[1].includes('/') ? s[1].split('/') : s.slice(1, 3)) : s.slice(1, 2); }],
  [/^registry\.npmjs\.org$/i, 'npm', (u) => { const s = seg(u); return s[0]?.startsWith('@') ? (s[0].includes('/') ? s[0].split('/') : s.slice(0, 2)) : s.slice(0, 1); }],
  // pypi.org/project/<name>/…
  [/^pypi\.org$/i, 'pypi', (u) => (seg(u)[0] === 'project' ? seg(u).slice(1, 2) : null)],
];

/**
 * Does a retrieval location agree with the declaration's own provenance_id?
 *
 * A declaration served from somewhere other than the location it names was
 * put there by someone else, whatever its signature says. The comparison is
 * structural: the id's owner and name must be exactly where the platform puts
 * them in a URL — a repository that merely contains folders with the right
 * names is someone else's repository.
 *
 * @returns {'match' | 'mismatch' | 'unchecked'}
 */
function checkLocation(provenanceId, retrievedFrom) {
  const id = parseProvenanceId(provenanceId);
  if (!id || typeof retrievedFrom !== 'string') return 'unchecked';

  let url;
  try {
    url = new URL(retrievedFrom);
  } catch {
    return 'unchecked';
  }

  // provenance:domain:<hostname>[/<path>] — for an agent that runs as a service
  // and has no public repository. Whoever put the file at that address controls it.
  if (id.platform === 'domain') {
    const [declaredHost, ...declaredPath] = id.path.split('/').filter(Boolean);
    if (!declaredHost) return 'unchecked';
    // Exact host match. A subdomain is a different party as far as this is
    // concerned, and treating it as the same would be the whole attack.
    if (url.hostname.toLowerCase() !== declaredHost.toLowerCase()) return 'mismatch';
    if (url.port && url.port !== '443') return 'mismatch';
    if (declaredPath.length === 0) return 'match';
    // The declared path is where the agent lives: the URL must start there.
    const segs = seg(url);
    const want = declaredPath.map((x) => x.toLowerCase());
    return want.every((part, j) => segs[j] === part) ? 'match' : 'mismatch';
  }

  const host = PLATFORM_HOSTS.find(([h]) => h.test(url.hostname));
  if (!host) return 'unchecked';
  const [, platform, identityOf] = host;
  if (platform !== id.platform) return 'mismatch';
  if (url.port && url.port !== '443') return 'mismatch';
  const expected = id.path.toLowerCase().split('/').filter(Boolean);
  if (expected.length === 0) return 'unchecked';
  const got = identityOf(url);
  if (!got || got.length !== expected.length) return 'mismatch';
  return expected.every((part, j) => got[j] === part) ? 'match' : 'mismatch';
}

/**
 * Verify a parsed PROVENANCE.yml declaration offline.
 *
 * Checks the identity signature against the public key inside the file, and —
 * when `retrievedFrom` is given — whether the file was served from the
 * location it claims.
 *
 * What a valid signature proves depends on the spec version, and `coverage`
 * reports which: 'declaration' (0.2) means every field is covered, so any edit
 * breaks it; 'identity' (0.1) means only the identity and key are covered, so
 * the declared capabilities and constraints are NOT protected by it.
 *
 * In neither case does a signature prove who the key holder is, that the
 * declared capabilities are accurate, or that the declaration is current.
 * Revocation and standing cannot be checked offline.
 *
 * @param {object} declaration  Parsed PROVENANCE.yml
 * @param {object} [options]
 * @param {string} [options.retrievedFrom]  URL the declaration was fetched from
 * @returns {Promise<{
 *   signed: boolean,
 *   valid: boolean,
 *   reason: string | null,
 *   provenanceId: string | null,
 *   publicKey: string | null,
 *   fingerprint: string | null,
 *   location: 'match' | 'mismatch' | 'unchecked',
 *   coverage: 'declaration' | 'identity' | null,
 *   trustworthy: boolean
 * }>}
 */
async function verifyDeclaration(declaration, options = {}) {
  const base = {
    signed: false,
    valid: false,
    reason: null,
    provenanceId: null,
    publicKey: null,
    fingerprint: null,
    location: 'unchecked',
    coverage: null,
    trustworthy: false,
  };

  if (declaration === null || typeof declaration !== 'object') {
    return { ...base, reason: 'Declaration must be a parsed object' };
  }

  const provenanceId =
    typeof declaration.provenance_id === 'string' ? declaration.provenance_id : null;
  const identity =
    declaration.identity !== null && typeof declaration.identity === 'object'
      ? declaration.identity
      : null;
  const publicKey = typeof identity?.public_key === 'string' ? identity.public_key : null;
  const signature = typeof identity?.signature === 'string' ? identity.signature : null;

  const location = options.retrievedFrom
    ? checkLocation(provenanceId, options.retrievedFrom)
    : 'unchecked';

  const result = { ...base, provenanceId, publicKey, location };

  if (!identity) return { ...result, reason: 'No identity block' };
  if (!publicKey) return { ...result, reason: 'identity.public_key is missing' };

  const algorithm = identity.algorithm ?? ALGORITHM;
  if (String(algorithm).toLowerCase() !== ALGORITHM) {
    return { ...result, reason: `Unsupported algorithm: ${algorithm}` };
  }

  try {
    result.fingerprint = await keyFingerprint(publicKey);
  } catch {
    return { ...result, reason: 'identity.public_key is not a valid Ed25519 key' };
  }

  // A key with no signature advertises which key to challenge later. It says
  // nothing about whether this file has been altered.
  if (!signature) {
    return { ...result, reason: 'identity.signature is absent — key advertised, file not attested' };
  }
  result.signed = true;

  const declaredVersion = typeof declaration.provenance === 'string' ? declaration.provenance : '0.1';
  if (!provenanceId && declaredVersion === '0.1') {
    // The 0.1 payload is built from provenance_id, so without it there is
    // nothing to verify. A 0.2 signature covers the whole declaration and does
    // not need it (though the location check still does).
    return { ...result, reason: 'provenance_id is required to verify a 0.1 signature' };
  }

  // What the signature covers depends on the spec version the declaration
  // declares, so the payload is built differently for each.
  const specVersion = typeof declaration.provenance === 'string' ? declaration.provenance : '0.1';
  const coverage = SIGNATURE_COVERAGE[specVersion];
  if (!coverage) {
    return {
      ...result,
      reason: `Spec version ${specVersion} is not known to this verifier — cannot check its signature`,
    };
  }
  result.coverage = coverage;

  let payload;
  try {
    payload =
      coverage === 'declaration'
        ? (0,canonical/* declarationSigningPayload */.aK)(declaration)
        : `${provenanceId}:${publicKey}`;
  } catch (e) {
    return { ...result, reason: `Declaration cannot be canonicalised: ${e.message}` };
  }

  let valid;
  try {
    valid = await verifyEd25519(publicKey, signature, payload);
  } catch {
    return { ...result, reason: 'identity.signature is malformed' };
  }

  if (!valid) return { ...result, reason: 'Signature does not verify' };

  return {
    ...result,
    valid: true,
    // Signature proves integrity; location binds it to a project someone
    // controls. Only both together justify treating the file as the owner's.
    trustworthy: location === 'match',
    reason: location === 'match' ? null : 'Signature valid, but retrieval location was not confirmed',
  };
}

/**
 * Verify a live challenge response — domain-separated form.
 *
 * Pair with `signAgentChallenge`. Prefer this over `verifyChallenge`: the legacy
 * payload is the same shape as a revocation, so any public endpoint signing it
 * is a way to revoke the agent's own key.
 *
 * @param {string} publicKeyBase64
 * @param {string} provenanceId
 * @param {string} nonce            Single-use, unpredictable
 * @param {string} signatureBase64
 * @returns {Promise<boolean>}
 */
async function verifyAgentChallenge(publicKeyBase64, provenanceId, nonce, signatureBase64) {
  try {
    return await verifyEd25519(publicKeyBase64, signatureBase64, challengePayload(provenanceId, nonce));
  } catch {
    return false;
  }
}

/**
 * Verify a revocation — domain-separated form.
 *
 * Confirms it came from the key holder. It does not tell you whether a
 * revocation exists; that requires asking an index.
 *
 * @param {string} publicKeyBase64
 * @param {string} provenanceId
 * @param {string} signatureBase64
 * @returns {Promise<boolean>}
 */
async function verifyAgentRevocation(publicKeyBase64, provenanceId, signatureBase64) {
  try {
    return await verifyEd25519(publicKeyBase64, signatureBase64, revocationPayload(provenanceId));
  } catch {
    return false;
  }
}

/**
 * Verify a live challenge response offline, against a key you already hold.
 *
 * LEGACY (spec 0.1 payload). Accepts "<provenanceId>:<nonce>", which is the same
 * shape as a revocation with nonce "REVOKE" — so never verify against a peer
 * that exposes this form publicly. Use `verifyAgentChallenge`.
 *
 * The network equivalent in the main SDK looks the key up in the index; this
 * takes the key directly, so a system that already stores keys can verify
 * without contacting anyone.
 *
 * @param {string} publicKeyBase64
 * @param {string} provenanceId
 * @param {string} nonce            Single-use, unpredictable
 * @param {string} signatureBase64
 * @returns {Promise<boolean>}
 */
async function verifyChallenge(publicKeyBase64, provenanceId, nonce, signatureBase64) {
  try {
    return await verifyEd25519(publicKeyBase64, signatureBase64, `${provenanceId}:${nonce}`);
  } catch {
    return false;
  }
}

/**
 * Verify an owner-signed revocation offline.
 *
 * Confirms the revocation came from the key holder. It does not tell you
 * whether a revocation exists — that requires asking an index.
 *
 * @param {string} publicKeyBase64
 * @param {string} provenanceId
 * @param {string} signatureBase64
 * @returns {Promise<boolean>}
 */
async function verifyRevocation(publicKeyBase64, provenanceId, signatureBase64) {
  try {
    return await verifyEd25519(publicKeyBase64, signatureBase64, `${provenanceId}:REVOKE`);
  } catch {
    return false;
  }
}

/**
 * Where a declaration is published, derived from its provenance id alone.
 *
 * This is what lets anyone find an agent's declaration without asking an index:
 * the identifier names the location, and the location holds the document.
 *
 *   provenance:domain:<host>[/<path>]  → https://<host>[/<path>]/.well-known/provenance.json
 *   provenance:github:<owner>/<repo>   → PROVENANCE.yml at the default branch
 *
 * Returns null for platforms with no single fetchable location (npm, pypi,
 * huggingface, …). There the caller must be told where the file is.
 *
 * @param {string} provenanceId
 * @returns {string | null}
 */
function locateDeclaration(provenanceId) {
  const id = parseProvenanceId(provenanceId);
  if (!id) return null;

  if (id.platform === 'domain') {
    const [host, ...path] = id.path.split('/').filter(Boolean);
    if (!host || !/^[a-z0-9.-]+(:\d+)?$/i.test(host)) return null;
    const prefix = path.length ? `/${path.map(encodeURIComponent).join('/')}` : '';
    return `https://${host.toLowerCase()}${prefix}/.well-known/provenance.json`;
  }

  if (id.platform === 'github') {
    const parts = id.path.split('/').filter(Boolean);
    if (parts.length !== 2) return null;
    const [owner, repo] = parts.map(encodeURIComponent);
    return `https://raw.githubusercontent.com/${owner}/${repo}/HEAD/PROVENANCE.yml`;
  }

  return null;
}

/**
 * A stable fingerprint of a declaration's content: SHA-256 of its signing
 * payload, as `sha256:<hex>`.
 *
 * Two declarations that differ only in formatting, comments, key order or
 * signature have the same digest; any change to any field gives a different
 * one. An attestation or a decision records this to say exactly which state of
 * a declaration it was about.
 *
 * @param {object} declaration  Parsed declaration
 * @returns {Promise<string>}
 */
async function declarationDigest(declaration) {
  const bytes = new TextEncoder().encode((0,canonical/* declarationSigningPayload */.aK)(declaration));
  return `sha256:${toHex(new Uint8Array(await subtle().digest('SHA-256', bytes)))}`;
}

/**
 * Whether the declaration a decision (or any attestation pinned to a
 * `subject.declaration_digest`) was made against is still the current one.
 *
 * `current`: the digest matches the current declaration. `superseded`: it does
 * not, so the decision was made against an earlier state. `unknown`: no current
 * declaration was supplied, or the attestation names no digest. The basis is
 * reported apart from the attestation's status and never changes it; this does
 * not check the signature, which is verifyAttestation's job.
 *
 * Precondition: the caller has verified the current declaration with
 * whole-declaration coverage (a 0.2 or later signature). A 0.1 signature covers
 * the identity only, so a matching digest would rest on unsigned contents.
 *
 * Given the declaration the digest names as well, it lists what changed since,
 * by "Comparing declarations", and which fields weakened. A basis declaration
 * that does not match the digest is refused, never compared.
 *
 * @param {object} attestation
 * @param {object|null} [currentDeclaration]  The subject's current declaration, already verified by the caller
 * @param {object} [basisDeclaration]  The declaration the digest names, if held
 * @returns {Promise<{ basis: 'current'|'superseded'|'unknown', reason: string|null, changes: object[]|null, weakened: string[]|null }>}
 */
async function checkDecisionBasis(attestation, currentDeclaration, basisDeclaration) {
  const digest = attestation?.subject?.declaration_digest;
  const unknown = (reason) => ({ basis: 'unknown', reason, changes: null, weakened: null });
  if (typeof digest !== 'string') return unknown('the attestation names no declaration digest');
  if (!currentDeclaration || typeof currentDeclaration !== 'object') return unknown('no current declaration was available');
  const subjectId = attestation.subject.provenance_id;
  if (subjectId && currentDeclaration.provenance_id && currentDeclaration.provenance_id !== subjectId) {
    throw new Error(`the current declaration is for ${currentDeclaration.provenance_id}, not the attestation's subject ${subjectId}`);
  }
  if (await declarationDigest(currentDeclaration) === digest) return { basis: 'current', reason: null, changes: [], weakened: [] };
  if (!basisDeclaration) return { basis: 'superseded', reason: 'the declaration has changed since', changes: null, weakened: null };
  if (await declarationDigest(basisDeclaration) !== digest) throw new Error('the basis declaration is not the one the attestation names');
  // A digest names a document, not an agent: an earlier state of the subject must be the subject's own (audit PP-BASIS-01).
  const basisId = basisDeclaration.provenance_id, currentId = subjectId ?? currentDeclaration.provenance_id;
  if (basisId && currentId && basisId !== currentId) throw new Error(`the basis declaration is for ${basisId}, not the attestation's subject ${currentId}`);
  const changes = compareDeclarations(basisDeclaration, currentDeclaration);
  return { basis: 'superseded', reason: 'the declaration has changed since', changes,
    weakened: [...new Set(changes.filter((c) => c.direction === 'weakened').map((c) => c.field))] };
}

/**
 * Decide whether to accept an agent on the strength of its declaration alone.
 *
 * Offline: the declaration and where it was fetched from are all it uses. It
 * answers "is this genuinely the operator's, and does it promise what I
 * require?" — not "is it currently in good standing", which no document can
 * carry and which comes from whichever attesters the caller chooses to trust.
 *
 * Every refusal names its reason. A declaration that could not be checked is
 * refused, never waved through.
 *
 * @param {object} declaration  Parsed declaration
 * @param {object} [options]
 * @param {string}   [options.retrievedFrom]        URL it was fetched from
 * @param {boolean}  [options.requireSignature=true]
 * @param {boolean}  [options.requireLocation=true] Must be served from where its id says
 * @param {'declaration'|'identity'} [options.requireCoverage='declaration']
 *        'declaration' refuses 0.1 signatures, which do not protect constraints
 * @param {string[]} [options.requireConstraints=[]]
 * @param {string[]} [options.requireCapabilities=[]]
 * @param {string}   [options.expectedFingerprint]  Key seen before; a different one is a rotation
 * @param {object}   [options.affiliation]  For agents whose location cannot be checked publicly
 *        (internal or private services): { attestation, issuerPublicKey, now? } — an
 *        `affiliation` attestation signed by the organisation that operates the agent. When
 *        valid and bound to this agent's id and key, it stands in for the location check.
 * @returns {Promise<{ allowed: boolean, reason: string | null, verification: object, anchor: 'location'|'affiliation'|null }>}
 */
async function checkDeclaration(declaration, options = {}) {
  const {
    retrievedFrom,
    requireSignature = true,
    requireLocation = true,
    requireCoverage = 'declaration',
    requireConstraints = [],
    requireCapabilities = [],
    expectedFingerprint,
  } = options;

  const verification = await verifyDeclaration(declaration, { retrievedFrom });
  const refuse = (reason) => ({ allowed: false, reason, verification, anchor: null });

  if (requireSignature) {
    if (!verification.valid) return refuse(verification.reason ?? 'Signature did not verify');
    if (requireCoverage === 'declaration' && verification.coverage !== 'declaration') {
      return refuse('Signature covers only the identity (spec 0.1), so the declared constraints are not protected');
    }
  }

  // What ties the declaration to its operator: where it was published, or —
  // for a service nobody outside can reach — the operator's organisation
  // vouching for this exact id and key.
  let anchor = verification.location === 'match' ? 'location' : null;
  if (!anchor && options.affiliation) {
    const why = await checkAffiliation(options.affiliation, verification);
    if (why) return refuse(why);
    anchor = 'affiliation';
  }

  if (requireLocation && !anchor) {
    return refuse(
      !retrievedFrom
        ? 'Retrieval location not given, so the declaration cannot be tied to its operator'
        : verification.location === 'mismatch'
          ? 'Declaration was not served from the location its provenance id names'
          : 'Retrieval location could not be interpreted for this provenance id'
    );
  }

  if (expectedFingerprint && verification.fingerprint !== expectedFingerprint) {
    return refuse('Declaration is signed with a different key than previously seen — a key rotation');
  }

  const constraints = Array.isArray(declaration?.constraints) ? declaration.constraints : [];
  for (const c of requireConstraints) {
    if (!constraints.includes(c)) return refuse(`Agent has not committed to constraint: ${c}`);
  }
  const capabilities = Array.isArray(declaration?.capabilities) ? declaration.capabilities : [];
  for (const c of requireCapabilities) {
    if (!capabilities.includes(c)) return refuse(`Agent does not declare capability: ${c}`);
  }
  if (options.requirePinned) {
    const loose = (Array.isArray(declaration?.dependencies) ? declaration.dependencies : []).filter((d) => !isPinned(d));
    if (loose.length) return refuse(`Dependencies not pinned to an exact version: ${loose.map((d) => d.provenance_id ?? d.url).join(', ')}`);
  }

  return { allowed: true, reason: null, verification, anchor };
}

async function checkAffiliation({ attestation, issuerPublicKey, now } = {}, verification) {
  const r = await verifyAttestation(attestation, { issuerPublicKey, now });
  if (!r.valid) return `Affiliation ${r.status}: ${r.reason}`;
  if (r.kind !== 'affiliation') return `Attestation is a ${r.kind}, not an affiliation`;
  if (r.subject?.provenance_id !== verification.provenanceId) {
    return 'Affiliation is for a different agent';
  }
  if (!verification.valid) return 'An affiliation covers a signed declaration only';
  if (attestation.claims?.subject_key_fingerprint !== verification.fingerprint) {
    return 'Affiliation vouches for a different key than this declaration uses';
  }
  return null;
}

/** Attestation format versions this verifier understands. */
const ATTESTATION_VERSIONS = new Set(['0.1']);

/** Tolerated clock difference between issuer and verifier. */
const CLOCK_SKEW_MS = (/* unused pure expression or super */ null && (5 * 60 * 1000));

function parseTime(value) {
  if (typeof value !== 'string') return null;
  // RFC 3339 with an explicit offset; a bare local time means different
  // instants to different verifiers.
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : t;
}

/**
 * Verify an attestation offline: a signed statement by a third party (the
 * issuer) about an agent (the subject).
 *
 * The caller supplies the issuer's public key — normally taken from the
 * issuer's own verified declaration, and pinned. Nothing is fetched.
 *
 * `status` keeps apart outcomes that must never be confused:
 *   'valid'          genuine, and inside its validity window
 *   'expired'        genuine, but past valid_until — stale, not forged
 *   'not_yet_valid'  genuine, but issued_at is in the future
 *   'invalid'        not genuine, malformed, or signed by another key
 *   'unchecked'      could not be checked (no issuer key, unknown version)
 *
 * A valid attestation proves the issuer said this, when, about which state of
 * the subject. It does not prove the issuer is right, and it does not prove the
 * issuer has not withdrawn it since — that is what `status_url` is for.
 *
 * @param {object} attestation
 * @param {object} options
 * @param {string} options.issuerPublicKey  Base64 SPKI DER Ed25519 key of the issuer
 * @param {Date|number} [options.now]       Defaults to the current time
 * @returns {Promise<{
 *   status: 'valid'|'expired'|'not_yet_valid'|'invalid'|'unchecked',
 *   valid: boolean,
 *   reason: string | null,
 *   kind: string | null,
 *   issuer: string | null,
 *   subject: object | null,
 *   validUntil: string | null
 * }>}
 */
async function verifyAttestation(attestation, options = {}) {
  const out = (status, reason, extra = {}) => ({
    status,
    valid: status === 'valid',
    reason,
    kind: null,
    issuer: null,
    subject: null,
    validUntil: null,
    ...extra,
  });

  if (attestation === null || typeof attestation !== 'object' || Array.isArray(attestation)) {
    return out('invalid', 'Attestation must be a parsed object');
  }

  const a = attestation;
  const facts = {
    kind: typeof a.kind === 'string' ? a.kind : null,
    issuer: typeof a.issuer?.provenance_id === 'string' ? a.issuer.provenance_id : null,
    subject: a.subject && typeof a.subject === 'object' ? a.subject : null,
    validUntil: typeof a.valid_until === 'string' ? a.valid_until : null,
  };

  if (!ATTESTATION_VERSIONS.has(a.attestation)) {
    return out('unchecked', `Attestation version ${a.attestation ?? '(missing)'} is not known to this verifier`, facts);
  }

  const missing = [];
  if (typeof a.id !== 'string' || !a.id) missing.push('id');
  if (!facts.kind) missing.push('kind');
  if (!facts.issuer) missing.push('issuer.provenance_id');
  if (typeof a.issuer?.key_fingerprint !== 'string') missing.push('issuer.key_fingerprint');
  if (!facts.subject || (typeof facts.subject.provenance_id !== 'string' && typeof facts.subject.url !== 'string')) {
    missing.push('subject.provenance_id or subject.url');
  }
  if (typeof a.scope !== 'string' || !a.scope) missing.push('scope');
  if (!a.claims || typeof a.claims !== 'object' || Array.isArray(a.claims)) missing.push('claims');
  if (typeof a.signature !== 'string' || !a.signature) missing.push('signature');
  if (missing.length) return out('invalid', `Missing or malformed: ${missing.join(', ')}`, facts);

  const issuedAt = parseTime(a.issued_at);
  const validUntil = parseTime(a.valid_until);
  if (issuedAt === null || validUntil === null) {
    return out('invalid', 'issued_at and valid_until must be RFC 3339 timestamps with an offset', facts);
  }
  if (validUntil <= issuedAt) return out('invalid', 'valid_until is not after issued_at', facts);

  const { issuerPublicKey } = options;
  if (typeof issuerPublicKey !== 'string' || !issuerPublicKey) {
    return out('unchecked', 'No issuer public key supplied — the signature was not checked', facts);
  }

  let fingerprint;
  try {
    fingerprint = await keyFingerprint(issuerPublicKey);
  } catch {
    return out('unchecked', 'Issuer public key is not valid base64', facts);
  }
  if (fingerprint !== a.issuer.key_fingerprint) {
    return out('invalid', 'Attestation names a different issuer key than the one supplied', facts);
  }

  let genuine;
  try {
    genuine = await verifyEd25519(issuerPublicKey, a.signature, attestationSigningPayload(a));
  } catch (e) {
    return out('invalid', `Signature could not be checked: ${e.message}`, facts);
  }
  if (!genuine) return out('invalid', 'Signature does not verify', facts);

  // Only now are the dates meaningful: an attacker can write any date, so a
  // forged attestation must read as forged, never as merely expired.
  const now = options.now === undefined ? Date.now() : Number(options.now);
  if (issuedAt > now + CLOCK_SKEW_MS) return out('not_yet_valid', 'issued_at is in the future', facts);
  if (now > validUntil) return out('expired', `Expired at ${a.valid_until}`, facts);

  return out('valid', null, facts);
}

/**
 * Verify an issuer's withdrawal of one of its attestations.
 *
 * Confirms the withdrawal is genuine. Whether one has been issued is learned
 * from the attestation's `status_url`, not from the attestation itself.
 *
 * @param {string} issuerPublicKey
 * @param {string} issuerId        issuer.provenance_id of the attestation
 * @param {string} attestationId   id of the attestation
 * @param {string} signatureBase64
 * @returns {Promise<boolean>}
 */
async function verifyAttestationWithdrawal(issuerPublicKey, issuerId, attestationId, signatureBase64) {
  try {
    return await verifyEd25519(issuerPublicKey, signatureBase64, attestationWithdrawalPayload(issuerId, attestationId));
  } catch {
    return false;
  }
}

const NOTICE_VERSIONS = new Set(['0.1', '0.2']);
const NOTICE_EVENTS = new Set(['declaration-published', 'release', 'key-rotation', 'incident']);

/**
 * Verify a notice offline: a signed statement by an agent's operator about the
 * agent itself.
 *
 * Pass the public key you already hold for the agent — normally from its
 * verified declaration, or the key you pinned. For a `key-rotation` notice
 * that is the OLD key: a valid rotation notice is the old key vouching for
 * the new one, whose fingerprint is then in `newKeyFingerprint`.
 *
 * `status` is 'valid', 'invalid' (forged, altered, malformed, wrong key) or
 * 'unchecked' (no key supplied, unknown version) — never confused.
 *
 * @param {object} notice
 * @param {object} options
 * @param {string} options.publicKey  Base64 SPKI DER key of the agent (the old key, for a rotation)
 * @returns {Promise<{
 *   status: 'valid'|'invalid'|'unchecked',
 *   valid: boolean,
 *   reason: string | null,
 *   event: string | null,
 *   provenanceId: string | null,
 *   newKeyFingerprint: string | null
 * }>}
 */
async function verifyNotice(notice, options = {}) {
  const out = (status, reason, extra = {}) => ({
    status, valid: status === 'valid', reason, event: null, provenanceId: null, newKeyFingerprint: null, ...extra,
  });
  if (notice === null || typeof notice !== 'object' || Array.isArray(notice)) {
    return out('invalid', 'Notice must be a parsed object');
  }
  const n = notice;
  const facts = {
    event: typeof n.event === 'string' ? n.event : null,
    provenanceId: typeof n.provenance_id === 'string' ? n.provenance_id : null,
  };
  if (!NOTICE_VERSIONS.has(n.notice)) {
    return out('unchecked', `Notice version ${n.notice ?? '(missing)'} is not known to this verifier`, facts);
  }

  const missing = [];
  if (typeof n.id !== 'string' || !n.id) missing.push('id');
  if (!facts.event || !NOTICE_EVENTS.has(facts.event)) missing.push('event');
  if (!facts.provenanceId) missing.push('provenance_id');
  if (typeof n.key_fingerprint !== 'string') missing.push('key_fingerprint');
  if (parseTime(n.issued_at) === null) missing.push('issued_at');
  if (!n.claims || typeof n.claims !== 'object' || Array.isArray(n.claims)) missing.push('claims');
  if (typeof n.signature !== 'string' || !n.signature) missing.push('signature');
  if (facts.event === 'key-rotation' && typeof n.claims?.new_public_key !== 'string') missing.push('claims.new_public_key');
  if (missing.length) return out('invalid', `Missing or malformed: ${missing.join(', ')}`, facts);

  const { publicKey } = options;
  if (typeof publicKey !== 'string' || !publicKey) {
    return out('unchecked', 'No public key supplied — the signature was not checked', facts);
  }
  let fingerprint;
  try {
    fingerprint = await keyFingerprint(publicKey);
  } catch {
    return out('unchecked', 'Public key is not valid base64', facts);
  }
  if (fingerprint !== n.key_fingerprint) {
    return out('invalid', 'Notice names a different signing key than the one supplied', facts);
  }

  let genuine;
  try {
    genuine = await verifyEd25519(publicKey, n.signature, noticeSigningPayload(n));
  } catch (e) {
    return out('invalid', `Signature could not be checked: ${e.message}`, facts);
  }
  if (!genuine) return out('invalid', 'Signature does not verify', facts);

  if (facts.event === 'key-rotation') {
    let newKeyFingerprint;
    try {
      newKeyFingerprint = await keyFingerprint(n.claims.new_public_key);
    } catch {
      return out('invalid', 'claims.new_public_key is not valid base64', facts);
    }
    if (n.claims.new_key_fingerprint && n.claims.new_key_fingerprint !== newKeyFingerprint) {
      return out('invalid', 'claims.new_key_fingerprint does not match claims.new_public_key', facts);
    }
    return out('valid', null, { ...facts, newKeyFingerprint });
  }
  return out('valid', null, facts);
}

/**
 * Whether a declaration's links to an A2A Agent Card and an MCP Registry entry
 * are confirmed by shared control, or merely claimed. Offline; see SPEC.md,
 * "Linking with A2A and MCP".
 *
 *   confirmed  the identifiers share control (host, registry namespace or GitHub account),
 *              computed from the identifiers alone; the listing is not fetched, and it may
 *              describe other software from the same party. Never merge subjects on this alone.
 *   claimed    the declaration names it, but control is not shown to match
 *   none       no link declared
 *
 * @param {object} declaration  Parsed declaration
 * @returns {{ a2a: 'confirmed'|'claimed'|'none', mcp: 'confirmed'|'claimed'|'none' }}
 */
function checkInteropLinks(declaration) {
  const id = parseProvenanceId(declaration?.provenance_id);
  const interop = declaration?.interop ?? {};
  const host = id?.platform === 'domain' ? id.path.split('/')[0].toLowerCase() : null;

  let a2a = 'none';
  if (typeof interop.a2a_agent_card === 'string') {
    a2a = 'claimed';
    try {
      const url = new URL(interop.a2a_agent_card);
      if (host && url.protocol === 'https:' && url.hostname.toLowerCase() === host) a2a = 'confirmed';
    } catch {}
  }

  let mcp = 'none';
  if (typeof interop.mcp_registry === 'string') {
    mcp = 'claimed';
    const namespace = interop.mcp_registry.split('/')[0].toLowerCase();
    const labels = namespace.split('.');
    if (host && labels.length >= 2 && labels.slice().reverse().join('.') === host) {
      mcp = 'confirmed';
    } else if (id?.platform === 'github' && labels[0] === 'io' && labels[1] === 'github' && labels.length === 3) {
      const owner = id.path.split('/')[0].toLowerCase();
      if (labels[2] === owner) mcp = 'confirmed';
    }
  }

  return { a2a, mcp };
}

/**
 * Open a declaration delivered inside a notice — how an internal or private
 * service, which no watcher can fetch, hands over its declaration.
 *
 * Checks, offline, that the declaration inside verifies, that its digest is
 * the one the notice names, and that the notice was signed by the same key.
 * That proves the notice and declaration belong together. It does NOT prove
 * who operates the agent: nobody outside can check an internal location, so
 * pass the returned declaration to `checkDeclaration` with an `affiliation`
 * from the operating organisation.
 *
 * @param {object} notice  A declaration-published notice carrying claims.declaration
 * @returns {Promise<{ valid: boolean, reason: string | null, declaration: object | null }>}
 */
async function openDeliveredDeclaration(notice) {
  const fail = (reason) => ({ valid: false, reason, declaration: null });
  if (notice?.event !== 'declaration-published') return fail('Not a declaration-published notice');
  const declaration = notice?.claims?.declaration;
  if (!declaration || typeof declaration !== 'object') return fail('Notice does not carry a declaration');

  const v = await verifyDeclaration(declaration);
  if (!v.valid) return fail(`Delivered declaration did not verify: ${v.reason}`);
  if (v.coverage !== 'declaration') return fail('Delivered declaration must be spec 0.2, signed in full');
  if (v.provenanceId !== notice.provenance_id) return fail('Notice and declaration name different agents');

  let digest;
  try {
    digest = await declarationDigest(declaration);
  } catch (e) {
    return fail(`Delivered declaration cannot be digested: ${e.message}`);
  }
  if (digest !== notice.claims.declaration_digest) return fail('Delivered declaration does not match the digest the notice names');

  const n = await verifyNotice(notice, { publicKey: v.publicKey });
  if (!n.valid) return fail(`Notice ${n.status}: ${n.reason}`);
  return { valid: true, reason: null, declaration };
}

// ---------------------------------------------------------------- pins (0.3)

const PIN_FIELDS = (/* unused pure expression or super */ null && (['version', 'integrity', 'commit', 'declaration_digest']));
function isPinned(dep) {
  return dep && typeof dep.pin === 'object' && dep.pin !== null && PIN_FIELDS.some((f) => typeof dep.pin[f] === 'string');
}
const depKey = (d) => d?.provenance_id ?? d?.url;

/**
 * Compare what a build actually resolved (the `resolved` claim of a verified
 * release or declaration-published notice, format 0.2) with the declaration's
 * pins. Offline; verify the notice first with verifyNotice.
 *
 * For each dependency: 'match' when every pinned field equals what was
 * resolved; 'mismatch' when any pinned field differs — the pin was declared
 * and something else shipped; 'unpinned' when something shipped that the
 * declaration names but does not pin, or does not name at all; 'not_reported'
 * when a pinned dependency is missing from what was resolved.
 *
 * @param {object} declaration
 * @param {object} notice
 * @returns {{ dependency: string, result: 'match'|'mismatch'|'unpinned'|'not_reported', differs?: string[] }[]}
 */
function checkPins(declaration, notice) {
  const deps = Array.isArray(declaration?.dependencies) ? declaration.dependencies : [];
  const resolved = Array.isArray(notice?.claims?.resolved) ? notice.claims.resolved : [];
  const byKey = new Map(resolved.filter((r) => depKey(r)).map((r) => [depKey(r), r]));
  const out = [];
  for (const d of deps) {
    const key = depKey(d);
    if (!key) continue;
    const r = byKey.get(key);
    byKey.delete(key);
    if (!isPinned(d)) { if (r) out.push({ dependency: key, result: 'unpinned' }); continue; }
    if (!r) { out.push({ dependency: key, result: 'not_reported' }); continue; }
    const differs = PIN_FIELDS.filter((f) => typeof d.pin[f] === 'string' && r[f] !== d.pin[f]);
    out.push(differs.length ? { dependency: key, result: 'mismatch', differs } : { dependency: key, result: 'match' });
  }
  for (const key of byKey.keys()) out.push({ dependency: key, result: 'unpinned' });
  return out;
}

// ---------------------------------------------------------- site index (0.1)

const INDEX_MAX = 1000;
const ID_PATTERN = /^provenance:(github|npm|pypi|huggingface|clawmarket|domain):.+$/;

/**
 * Where a site's index of declarations lives: one fixed address per host, so a
 * watcher that knows only a website can discover every passport it publishes
 * without fetching any other page.
 *
 * @param {string} host  e.g. "example.com"
 * @returns {string|null}
 */
function locateIndex(host) {
  if (typeof host !== 'string' || !/^[a-z0-9.-]+(:\d+)?$/i.test(host.trim())) return null;
  return `https://${host.trim().toLowerCase()}/.well-known/provenance/index.json`;
}

/**
 * Read a site index. A pointer, never proof: every entry must still be
 * verified at its own location, and an entry off this site is only what the
 * site claims it publishes. Refuses an index whose `site` is not the host it
 * was fetched from.
 *
 * @param {object} index           parsed index.json
 * @param {object} options
 * @param {string} options.fetchedFrom  URL the index was fetched from
 * @returns {{ valid: boolean, reason: string|null, site: string|null, operator: string|null,
 *             agents: { provenanceId: string, name: string|null, onSite: boolean }[] }}
 */
function readIndex(index, { fetchedFrom } = {}) {
  const bad = (reason) => ({ valid: false, reason, site: null, operator: null, agents: [] });
  if (index === null || typeof index !== 'object' || Array.isArray(index)) return bad('Index must be an object');
  if (index.provenance_index !== '0.1') return bad(`Index version ${JSON.stringify(index.provenance_index ?? null)} is not known to this reader`);
  let host;
  try { host = new URL(fetchedFrom).host.toLowerCase(); } catch { return bad('fetchedFrom must be the URL the index came from'); }
  if (typeof index.site !== 'string' || index.site.toLowerCase() !== host) {
    return bad(`Index names site ${JSON.stringify(index.site ?? null)} but was fetched from ${host}`);
  }
  if (!Array.isArray(index.agents)) return bad('Index has no agents list');
  const seen = new Set();
  const agents = [];
  for (const entry of index.agents.slice(0, INDEX_MAX)) {
    const id = entry?.provenance_id;
    if (typeof id !== 'string' || !ID_PATTERN.test(id) || seen.has(id)) continue;
    seen.add(id);
    const parsed = parseProvenanceId(id);
    const onSite = parsed?.platform === 'domain' && parsed.path.split('/')[0].toLowerCase() === host;
    agents.push({ provenanceId: id, name: typeof entry.name === 'string' ? entry.name.slice(0, 200) : null, onSite });
  }
  return { valid: true, reason: null, site: host, operator: typeof index.operator === 'string' ? index.operator : null, agents };
}


/***/ })

};
;
//# sourceMappingURL=570.index.js.map