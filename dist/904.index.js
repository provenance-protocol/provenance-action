"use strict";
exports.id = 904;
exports.ids = [904];
exports.modules = {

/***/ 1044:
/***/ ((__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) => {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   MI: () => (/* binding */ noticeSigningPayload),
/* harmony export */   aK: () => (/* binding */ declarationSigningPayload)
/* harmony export */ });
/* unused harmony exports CanonicalError, CHALLENGE_DOMAIN, REVOCATION_DOMAIN, ATTESTATION_DOMAIN, ATTESTATION_WITHDRAWAL_DOMAIN, NOTICE_DOMAIN, KEY_HISTORY_DOMAIN, challengePayload, revocationPayload, attestationSigningPayload, attestationWithdrawalPayload, keyHistorySigningPayload, canonicalJson, DECLARATION_SIGNING_DOMAIN */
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
const KEY_HISTORY_DOMAIN = 'provenance-key-history-v1';

const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
/** The member with its own signature taken out: a signature cannot cover itself, or its twin. */
const unsigned = (v) => { if (!isPlain(v)) return v; const { signature: _excluded, ...rest } = v; return rest; };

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
    // Both keys sign the same bytes, and those bytes name both keys: neither can be taken off or swapped.
    if (declaration.provenance === '0.4' && 'second_key' in identityRest) {
      covered.identity = { ...identityRest, second_key: unsigned(identityRest.second_key) };
    }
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
  if (attestation.attestation === '0.2' && 'second_signature' in covered) covered.second_signature = unsigned(covered.second_signature);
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
  if (notice.notice === '0.3') {
    if ('second_signature' in covered) covered.second_signature = unsigned(covered.second_signature);
    if (isPlain(covered.claims) && Array.isArray(covered.claims.new_key_proofs)) {
      covered.claims = { ...covered.claims, new_key_proofs: covered.claims.new_key_proofs.map(unsigned) };
    }
  }
  return `${NOTICE_DOMAIN}:${canonicalValue(covered)}`;
}

/**
 * The exact string a key history is signed over: the canonical form of the
 * whole document without `signature` and without `second_signature.signature`.
 *
 * @param {object} history
 * @returns {string}
 */
function keyHistorySigningPayload(history) {
  if (!isPlain(history)) throw new CanonicalError('Key history must be a parsed object');
  const { signature: _excluded, ...covered } = history;
  if ('second_signature' in covered) covered.second_signature = unsigned(covered.second_signature);
  return `${KEY_HISTORY_DOMAIN}:${canonicalValue(covered)}`;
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

/***/ 3845:
/***/ ((__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) => {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   AP: () => (/* binding */ verifySecond),
/* harmony export */   C$: () => (/* binding */ secondPublicKeyBytes),
/* harmony export */   GW: () => (/* binding */ signSecond),
/* harmony export */   Hy: () => (/* binding */ algorithmOf),
/* harmony export */   Ij: () => (/* binding */ isSecondMethod),
/* harmony export */   Iy: () => (/* binding */ SecondKeyUnavailable),
/* harmony export */   J8: () => (/* binding */ METHODS),
/* harmony export */   Q6: () => (/* binding */ secondPrivateKeyMethod),
/* harmony export */   Tj: () => (/* binding */ unsupportedMethod),
/* harmony export */   cm: () => (/* binding */ secondKeyEngine),
/* harmony export */   ky: () => (/* binding */ engineOf)
/* harmony export */ });
/* unused harmony exports SECOND_KEY_ALGORITHMS, SECOND_KEY_ALGORITHM, encodeBase64, strictBase64, spkiFromRaw, pkcs8FromSeed, canSignSecond, secondPublicFromPrivate, registerLibraryVerifier */
/**
 * provenance-protocol — the signature methods, and the encodings of an ML-DSA key
 *
 * ML-DSA (FIPS 204) in its pure form with an empty context. Public keys are SPKI
 * DER (RFC 9881), signatures the raw bytes. This module holds the table of
 * methods, the encodings, and finds something able to compute: Node's own
 * crypto (24.6 or later), or, for checking only, a verifier registered by
 * './second-key-library.js'.
 *
 * It never signs with a library. Code that signs runs beside the first key.
 */

const hex = (s) => Uint8Array.from(s.match(/../g), (x) => parseInt(x, 16));

/**
 * Every signature method this version supports, as in SPEC.md ("Signature
 * methods"). A later method is a new row here and there, with test vectors.
 */
const METHODS = {
  ed25519: { name: 'Ed25519' },
  'ml-dsa-65': { name: 'ML-DSA-65', oid: '608648016503040312', publicKeyBytes: 1952, signatureBytes: 3309 },
  'ml-dsa-87': { name: 'ML-DSA-87', oid: '608648016503040313', publicKeyBytes: 2592, signatureBytes: 4627 },
};
/** The methods a second key can have. A passport's only key can have any method of the table. */
const SECOND_KEY_ALGORITHMS = Object.keys(METHODS).filter((m) => m !== 'ed25519');

/** What a new ML-DSA key is made with. The one place that decides it: everything that reads accepts every row above. */
const SECOND_KEY_ALGORITHM = 'ml-dsa-87';

const isSecondMethod = (m) => SECOND_KEY_ALGORITHMS.includes(m);

/** The first of these names that is a method name, but not of a method supported here; null when there is none. */
const unsupportedMethod = (names) => names.find((m) => typeof m === 'string' && /^[a-z0-9][a-z0-9-]{0,62}$/.test(m) && !(Object.hasOwn(METHODS, m))) ?? null;

const two = (n) => n.toString(16).padStart(4, '0');
for (const m of SECOND_KEY_ALGORITHMS) {
  const r = METHODS[m];
  /** SEQUENCE { SEQUENCE { OID }, BIT STRING } */
  r.spki = hex(`3082${two(r.publicKeyBytes + 18)}300b0609${r.oid}0382${two(r.publicKeyBytes + 1)}00`);
  /** PKCS8 holding the 32-byte seed only, the form RFC 9881 recommends. */
  r.pkcs8 = hex(`3034020100300b0609${r.oid}04228020`);
}
const ED25519_SPKI_PREFIX = hex('302a300506032b6570032100');

const NODE = typeof globalThis.process?.versions?.node === 'string' ? globalThis.process.versions.node : null;
const LIBRARY_ALONE = 'Could not be checked: here only a library that has had no independent audit can check ML-DSA, and nothing else shows that this is genuine. Use Node 24.6 or later (a free download), or accept the library yourself: acceptLibrary: true, or --accept-library on the command line.';

/**
 * ML-DSA was not computed here, or not by something that can decide alone. Never a verdict on a document.
 * `why`: 'sign', 'check' (nothing here can), 'failed' (what should have computed it stopped with an error), or
 * 'library-only' (only the unaudited library could, and the caller did not accept that).
 */
class SecondKeyUnavailable extends Error {
  constructor(why = 'check', detail = null) {
    super(why === 'sign' ? `Signing with ML-DSA needs Node 24.6 or later, a free download${NODE ? `; this is Node ${NODE}` : ''}. Nothing was signed.`
      : why === 'library-only' ? LIBRARY_ALONE
      : why === 'failed' ? `Could not be checked: the program that computes ML-DSA stopped with an error (${detail}). Nothing was found wrong with the document itself.`
      : `The ML-DSA signature could not be checked on this computer: that needs Node 24.6 or later, a free download${NODE ? `; this is Node ${NODE}` : ''}.${libraryProblem ? ` ${libraryProblem}` : ''}`);
    this.name = 'SecondKeyUnavailable';
    this.code = 'SECOND_KEY_UNAVAILABLE';
    this.why = why;
    this.detail = detail;
  }
}

const startsWith = (bytes, prefix) => prefix.every((b, i) => bytes[i] === b);

function decode(value) {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
function encodeBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s);
}

/**
 * Base64 in its one accepted form: standard alphabet, padded, no whitespace,
 * no stray bits. Two spellings of one signature would be two documents.
 */
function strictBase64(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new Error('not standard, padded base64');
  }
  const bytes = decode(value);
  if (encodeBase64(bytes) !== value) throw new Error('not canonical base64');
  return bytes;
}

/** Which signature method a public key belongs to, read from the key itself; null when none known here. */
function algorithmOf(publicKeyBase64) {
  let b;
  try { b = decode(String(publicKeyBase64).replace(/\s+/g, '')); } catch { return null; }
  if (b.length === ED25519_SPKI_PREFIX.length + 32 && startsWith(b, ED25519_SPKI_PREFIX)) return 'ed25519';
  return SECOND_KEY_ALGORITHMS.find((m) => isKeyOf(m, b)) ?? null;
}
const isKeyOf = (m, b) => b.length === METHODS[m].spki.length + METHODS[m].publicKeyBytes && startsWith(b, METHODS[m].spki);

/** Throws unless this is a public key of exactly this method, in its one accepted encoding. */
function secondPublicKeyBytes(publicKeyBase64, method) {
  const b = strictBase64(publicKeyBase64);
  if (!isSecondMethod(method) || !isKeyOf(method, b)) throw new Error(`not an ${METHODS[method]?.name ?? 'ML-DSA'} public key`);
  return b;
}

const spkiFromRaw = (raw, method) => join(METHODS[method].spki, raw);
/** The method of an ML-DSA private key (PKCS8 DER holding the seed), or null when it is not one. */
const secondPrivateKeyMethod = (bytes) => (bytes.length === 54 ? SECOND_KEY_ALGORITHMS.find((m) => startsWith(bytes, METHODS[m].pkcs8)) ?? null : null);
const pkcs8FromSeed = (seed, method) => join(METHODS[method].pkcs8, seed);
function join(a, b) { const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out; }

// Reached without an import statement, so this file still loads in a browser.
const nodeCrypto = () => { try { return globalThis.process?.getBuiltinModule?.('node:crypto') ?? null; } catch { return null; } };

let native; // undefined until looked for
/** Node's own ML-DSA, or null. Judged by what the runtime says the keys are, not by a version number: all levels or none. */
function builtIn() {
  if (native !== undefined) return native;
  const c = nodeCrypto();
  try {
    native = SECOND_KEY_ALGORITHMS.every((m) =>
      c.createPublicKey({ key: Buffer.from(spkiFromRaw(new Uint8Array(METHODS[m].publicKeyBytes), m)), format: 'der', type: 'spki' }).asymmetricKeyType === m) ? c : null;
  } catch { native = null; }
  return native;
}

/** Can this computer sign with an ML-DSA key? Only Node's own code ever does (24.6 or later). */
const canSignSecond = () => Boolean(builtIn());

/** Sign with an ML-DSA key (PKCS8 DER holding the seed). Hedged, as FIPS 204 prefers. */
function signSecond(pkcs8, message) {
  const c = builtIn();
  if (!c) throw new SecondKeyUnavailable('sign');
  return encodeBase64(c.sign(null, message, c.createPrivateKey({ key: Buffer.from(pkcs8), format: 'der', type: 'pkcs8' })));
}

/** The public half of an ML-DSA private key, as base64 SPKI DER. */
function secondPublicFromPrivate(pkcs8) {
  const c = builtIn();
  if (!c) throw new SecondKeyUnavailable('sign');
  return encodeBase64(c.createPublicKey(c.createPrivateKey({ key: Buffer.from(pkcs8), format: 'der', type: 'pkcs8' })).export({ type: 'spki', format: 'der' }));
}

let library = null, libraryIs = null, libraryProblem = null;
/**
 * Used by './second-key-library.js': (method, signature, message, raw public key) => boolean, with the name and version of
 * what computes, or with why the installed one is not used. Checking only: there is no way to register a signer.
 */
function registerLibraryVerifier(verify, { name = 'library', version = null, problem = null } = {}) {
  library = verify; libraryIs = verify ? { engine: name, version } : null; libraryProblem = verify ? null : problem;
}

/** What will check an ML-DSA signature here: 'built-in', 'library', or null for nothing. */
function secondKeyEngine() {
  return builtIn() ? 'built-in' : library ? 'library' : null;
}

/** Who computes a signature of this method here, and in which version. */
function engineOf(method) {
  if (!isSecondMethod(method)) return { engine: 'web-crypto', version: NODE };
  return builtIn() ? { engine: 'node', version: NODE } : libraryIs ?? { engine: null, version: null };
}

/**
 * @param {string} method  The method the document names. A key of another one never verifies.
 * @returns {boolean} whether the signature verifies. False for one of the wrong length or spelling.
 * @throws {SecondKeyUnavailable} when nothing here can compute it, or what should have done so stopped with an error:
 *         that is not the same as "wrong", so it is never returned as false
 */
function verifySecond(method, publicKeyBase64, signatureBase64, message) {
  const spki = secondPublicKeyBytes(publicKeyBase64, method);
  let signature;
  try { signature = strictBase64(signatureBase64); } catch { return false; }
  if (signature.length !== METHODS[method].signatureBytes) return false;
  const c = builtIn();
  if (!c && !library) throw new SecondKeyUnavailable('check');
  let good;
  try {
    good = c ? c.verify(null, message, c.createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' }), signature)
      : library(method, signature, message, spki.subarray(METHODS[method].spki.length));
  } catch (e) { throw new SecondKeyUnavailable('failed', e?.code ?? e?.name ?? 'unknown'); }
  if (typeof good !== 'boolean') throw new SecondKeyUnavailable('failed', 'no yes or no');
  return good;
}


/***/ }),

/***/ 1904:
/***/ ((__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) => {


// EXPORTS
__webpack_require__.d(__webpack_exports__, {
  checkLocation: () => (/* binding */ checkLocation),
  declarationDigest: () => (/* binding */ declarationDigest),
  keyFingerprint: () => (/* binding */ keyFingerprint),
  verifyDeclaration: () => (/* binding */ verifyDeclaration)
});

// UNUSED EXPORTS: SECOND_KEY_ALGORITHM, SECOND_KEY_ALGORITHMS, SIGNATURE_METHODS, SecondKeyUnavailable, checkDecisionBasis, checkDeclaration, checkInteropLinks, checkPins, continuityOf, keyHistoryDigest, keyHistoryLocation, locateDeclaration, locateIndex, openDeliveredDeclaration, parseProvenanceId, readIndex, readIssuer, secondKeyEngine, verifyAgentChallenge, verifyAgentRevocation, verifyAttestation, verifyAttestationWithdrawal, verifyChallenge, verifyKeyHistory, verifyNotice, verifyRevocation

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
/** Compared as one thing: a second key is added, removed or replaced, never "its algorithm appeared". */
const SECOND_KEY = 'identity.second_key';
const withoutSignature = (v) => { if (!isObject(v)) return v; const { signature: _own, ...rest } = v; return rest; };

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
    case SECOND_KEY:
    case 'key_history':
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
  if (path === SECOND_KEY) { a = withoutSignature(a); b = withoutSignature(b); }
  if (IGNORED.has(path) || same(a, b)) return;

  if (Array.isArray(a) || Array.isArray(b)) {
    if ((a === undefined || Array.isArray(a)) && (b === undefined || Array.isArray(b))) {
      compareLists(path, a ?? [], b ?? [], out);
      return;
    }
  }

  if (path !== SECOND_KEY && (a === undefined || isObject(a)) && (b === undefined || isObject(b)) && (isObject(a) || isObject(b))) {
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
  // Without its second key a declaration is easier to forge; without its key history, earlier signatures cannot be placed.
  if (['identity.public_key', 'provenance_id', SECOND_KEY, 'key_history'].includes(path)) return 'weakened';
  return 'neutral';
}

function addedScalarDirection(path, value) {
  if (path === 'changes.notice_period' || (path === 'oversight.pausable_by_customer' && value === true)) return 'strengthened';
  if (path === 'data.training_use' && value !== 'yes') return 'strengthened';
  if (path === 'data.retention' || path === SECOND_KEY) return 'strengthened';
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
  const all = [];
  walk('', before, after, all);
  // A key of another method is one change of key, not a change of key and a change of method.
  const keyChanged = all.some((c) => c.field === 'identity.public_key');
  const out = all.filter((c) => !(keyChanged && c.field === 'identity.algorithm' && [c.from, c.to, c.value].some((m) => m !== undefined && m !== 'ed25519')));
  return out.map((c) => ({ ...c, announced: c.direction === 'weakened' ? announced(c, before) : false }));
}

// EXTERNAL MODULE: ./node_modules/provenance-protocol/src/canonical.js
var canonical = __webpack_require__(1044);
// EXTERNAL MODULE: ./node_modules/provenance-protocol/src/mldsa.js
var mldsa = __webpack_require__(3845);
;// CONCATENATED MODULE: ./node_modules/provenance-protocol/src/signatures.js
/**
 * provenance-protocol — what one or two signatures amount to
 *
 * Every document that can carry two signatures is judged here, by one ordered
 * table (SPEC.md, "Two signatures"). The first row that applies decides, so two
 * implementations give the same answer to the same document.
 */



/** The signature methods this version supports. */
const SIGNATURE_METHODS = Object.keys(mldsa/* METHODS */.J8);

/** The methods a caller no longer relies on. An unknown name is a mistake, never ignored. */
function signatures_distrustSet(distrust) {
  if (distrust === undefined || distrust === null) return new Set();
  if (!Array.isArray(distrust)) throw new TypeError(`distrust must be a list of ${SIGNATURE_METHODS.join(', ')}`);
  for (const m of distrust) if (!SIGNATURE_METHODS.includes(m)) throw new TypeError(`distrust: ${JSON.stringify(m)} is not a signature method known here (${SIGNATURE_METHODS.join(', ')})`);
  return new Set(distrust);
}

function signatures_subtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error('Web Crypto API (crypto.subtle) not available');
  return s;
}

function signatures_fromBase64(value) {
  if (typeof value !== 'string' || value.length === 0) throw new Error('not base64');
  // atob is available in browsers and Node 18+; avoids depending on Buffer.
  const binary = atob(value.replace(/\s+/g, ''));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function signatures_toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function signatures_verifyEd25519(publicKeyBase64, signatureBase64, message) {
  const key = await signatures_subtle().importKey('spki', signatures_fromBase64(publicKeyBase64), { name: 'Ed25519' }, false, ['verify']);
  return signatures_subtle().verify('Ed25519', key, signatures_fromBase64(signatureBase64), new TextEncoder().encode(message));
}

/** A computer without Ed25519 at all: its own limit, and nothing about the document. */
const cannotEd25519 = (e) => !globalThis.crypto?.subtle || e?.name === 'NotSupportedError';

/**
 * One signature on its own: 'verified', 'wrong', 'missing', 'not-relied-on' or 'not-checked'. `engine` and
 * `engineVersion` say who computed it, and are null when nobody did.
 *
 * @param {{ role: 'first'|'second', algorithm: string, publicKey: string|null, signature: string|null, keyFingerprint?: string|null }} slot
 */
async function signatures_checkOne(slot, message, distrust) {
  const { role, algorithm, publicKey, signature, keyFingerprint = null } = slot;
  const is = (result, detail = null) => {
    const by = ['verified', 'wrong'].includes(result) && detail === null ? (0,mldsa/* engineOf */.ky)(algorithm) : { engine: null, version: null };
    return { role, algorithm, keyFingerprint, result, detail, engine: by.engine, engineVersion: by.version };
  };
  if (distrust.has(algorithm)) return is('not-relied-on');
  if (signature === null || signature === undefined) return is('missing'); // an empty text is a wrong signature, not an absent one
  if (!publicKey) return is('not-checked', 'key');
  try {
    const good = (0,mldsa/* isSecondMethod */.Ij)(algorithm)
      ? (0,mldsa/* verifySecond */.AP)(algorithm, publicKey, signature, new TextEncoder().encode(message))
      : await signatures_verifyEd25519(publicKey, signature, message);
    return is(good ? 'verified' : 'wrong');
  } catch (e) {
    if (e instanceof mldsa/* SecondKeyUnavailable */.Iy) return is('not-checked', e.why === 'failed' ? `failed: ${e.detail}` : 'runtime');
    return !(0,mldsa/* isSecondMethod */.Ij)(algorithm) && cannotEd25519(e) ? is('not-checked', 'runtime') : is('wrong', 'malformed');
  }
}

/** Why a signature could not be computed here, in words. */
const signatures_whyNotChecked = (c) => (c.detail.startsWith('failed: ') ? new mldsa/* SecondKeyUnavailable */.Iy('failed', c.detail.slice(8)).message
  : (0,mldsa/* isSecondMethod */.Ij)(c.algorithm) ? new mldsa/* SecondKeyUnavailable */.Iy('check').message : 'The Ed25519 signature could not be checked: this computer cannot compute Ed25519.');

/** Was this answer computed by the library, which has had no independent audit? */
const byLibrary = (c) => (0,mldsa/* isSecondMethod */.Ij)(c.algorithm) && (c.result === 'verified' || c.result === 'wrong') && c.detail === null && (0,mldsa/* secondKeyEngine */.cm)() === 'library';

/**
 * Is the library all there is? What it says then establishes nothing, good or bad, unless the caller accepted it. A
 * signature that something else computed and found good stands beside it, unless its key was reported stolen.
 */
function signatures_libraryAlone(checked, standing = {}) {
  return checked.some(byLibrary) && !checked.some((c) => c.result === 'verified' && !byLibrary(c) && standing[c.role] !== 'stolen');
}

/**
 * The overall answer. `checked` comes from checkOne; `standing` says, per role,
 * what the issuer's key history says of the key: 'current' (also when there is
 * no history and it is the declared key), 'earlier', 'unlisted', 'outside'
 * (dated when the key was not in use), 'stolen', or 'stolen-later' (reported
 * stolen, but the document is known to have existed before that).
 *
 * `secondRequired`: it must not rest on Ed25519 alone. A second signature that
 * verifies satisfies that, and so does the only one when its key is ML-DSA. The
 * caller leaves it out only when the key that should have made it is of a method
 * no longer relied on; what the document says of itself never waives it.
 * Two independent signatures are another question: `signedBy` is then 'both'.
 *
 * @returns {{ status: 'valid'|'invalid'|'unchecked', code: string, reason: string|null, signedBy: 'one'|'both'|'one-of-two'|null, earlierKey: boolean, stolenLater: boolean }}
 */
function signatures_overall(checked, { history = 'none', historyReason = null, standing = {}, secondRequired = false, acceptLibrary = false, noun = 'document' } = {}) {
  const say = (status, code, reason, extra = {}) => ({ status, code, reason, signedBy: null, earlierKey: false, stolenLater: false, ...extra });
  const relied = checked.filter((c) => c.result !== 'not-relied-on');
  const present = relied.filter((c) => c.result !== 'missing');
  if (!present.length) {
    return say('unchecked', 'not-relied-on', 'Could not be checked: it carries no signature by a method you still rely on');
  }
  const alone = !acceptLibrary && signatures_libraryAlone(checked, standing);
  const wrong = present.find((c) => c.result === 'wrong' && !(alone && byLibrary(c)));
  if (wrong) return say('invalid', 'wrong-signature', wrong.role === 'second' ? `The second signature (${mldsa/* METHODS */.J8[wrong.algorithm].name}) does not verify` : 'Signature does not verify');
  const stopped = present.find((c) => c.result === 'not-checked' && c.detail !== 'key');
  if (stopped) return say('unchecked', 'runtime', signatures_whyNotChecked(stopped));
  if (alone) return say('unchecked', 'library-only', new mldsa/* SecondKeyUnavailable */.Iy('library-only').message);
  if (history === 'unusable') return say('unchecked', 'history-unusable', `The issuer's key history could not be used: ${historyReason}`);
  for (const c of present) {
    if (standing[c.role] === 'unlisted' || c.detail === 'key') return say('invalid', 'key-not-issuers', `The ${c.role} signature names a key that is not the issuer's`);
    if (standing[c.role] === 'outside') return say('invalid', 'key-not-issuers', `The ${c.role} signature is by a key that was not in use at the date the ${noun} states`);
  }
  const usable = present.filter((c) => standing[c.role] !== 'stolen');
  if (!usable.length) {
    return say('unchecked', 'key-stolen', `Its key was later reported compromised, and nothing shows that the ${noun} existed before that`);
  }
  const second = checked.find((c) => c.role === 'second');
  if (secondRequired && second?.result !== 'verified' && !(0,mldsa/* isSecondMethod */.Ij)(present[0].algorithm)) {
    return say('invalid', 'second-missing', 'The second signature that the issuer requires for this is missing');
  }
  return say('valid', 'ok', null, {
    signedBy: !second || second.result === 'missing' ? 'one' : usable.length === 2 ? 'both' : 'one-of-two',
    earlierKey: usable.some((c) => standing[c.role] === 'earlier'),
    stolenLater: usable.every((c) => standing[c.role] === 'stolen-later'),
  });
}

;// CONCATENATED MODULE: ./node_modules/provenance-protocol/src/history.js
/**
 * provenance-protocol — an issuer's key history
 *
 * A signature proves which key made it. Whether that key was the issuer's when
 * the document says it was signed is a second question, and the issuer's
 * present declaration cannot answer it once a key has changed. The key history
 * (SPEC.md, "Key history") does: every key, from when to when, and how it ended.
 *
 * Offline. The caller fetches; nothing here does.
 */





const KNOWN_VERSIONS = (/* unused pure expression or super */ null && (['0.1']));
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const time = (v) => (typeof v === 'string' && TIME.test(v) && !Number.isNaN(Date.parse(v)) ? Date.parse(v) : null);
const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const fingerprintOf = async (b64) => toHex(new Uint8Array(await subtle().digest('SHA-256', fromBase64(b64))));

/** SHA-256 of what a key history signs, as `sha256:<hex>`. Keep it with the sequence to notice a history that was rewritten. */
async function keyHistoryDigest(history) {
  return `sha256:${toHex(new Uint8Array(await subtle().digest('SHA-256', new TextEncoder().encode(keyHistorySigningPayload(history)))))}`;
}

async function readKeys(keys) {
  if (!Array.isArray(keys) || !keys.length) throw new Error('it lists no keys');
  const out = [];
  for (const [i, k] of keys.entries()) {
    const at = `key ${i + 1}`;
    if (!isPlain(k)) throw new Error(`${at} is not an object`);
    if (k.role !== 'first' && k.role !== 'second') throw new Error(`${at} has no known role`);
    const unknown = unsupportedMethod([k.algorithm]);
    if (unknown) throw new Error(`${at} is of the method ${unknown}, which this version of the tool does not support`);
    const wanted = k.role === 'second' ? SECOND_KEY_ALGORITHMS : ['ed25519', ...SECOND_KEY_ALGORITHMS];
    if (!wanted.includes(k.algorithm) || algorithmOf(k.public_key) !== k.algorithm) throw new Error(`${at} is not a ${k.role} key of the method it names`);
    if (isSecondMethod(k.algorithm)) secondPublicKeyBytes(k.public_key, k.algorithm);
    if (await fingerprintOf(k.public_key) !== k.key_fingerprint) throw new Error(`${at} has a fingerprint that is not its own`);
    const from = time(k.valid_from), to = 'valid_to' in k ? time(k.valid_to) : undefined;
    if (from === null || to === null || (to !== undefined && to < from)) throw new Error(`${at} has dates that make no sense`);
    if ((to === undefined) !== (k.ended === undefined)) throw new Error(`${at} must say both when and how it ended, or neither`);
    if (k.ended !== undefined && !['rotated', 'lost', 'compromised'].includes(k.ended)) throw new Error(`${at} ended in a way not known here`);
    const compromised = 'compromised_at' in k ? time(k.compromised_at) : undefined;
    if ((k.ended === 'compromised') !== (compromised !== undefined) || compromised === null) throw new Error(`${at}: compromised_at goes with ended: compromised, and only with it`);
    out.push({ role: k.role, algorithm: k.algorithm, publicKey: k.public_key, fingerprint: k.key_fingerprint, from, to: to ?? null, ended: k.ended ?? null, compromisedAt: compromised ?? null });
  }
  for (const k of out) {
    const same = out.filter((x) => x.fingerprint === k.fingerprint);
    if (same.length === 1) continue;
    // One move, from second to first place, and never back. Its two periods do not touch, so no instant counts in both.
    const [was, is] = ['second', 'first'].map((r) => same.find((x) => x.role === r));
    if (same.length > 2 || !was || !is || was.ended !== 'rotated' || is.from <= was.to) throw new Error('it lists one key twice, other than once as second key and later as first');
  }
  const current = (role) => out.filter((k) => k.role === role && k.ended === null);
  if (current('first').length !== 1) throw new Error('it must name exactly one current first key');
  if (current('second').length > 1) throw new Error('it names more than one current second key');
  if (current('second').length && current('first')[0].algorithm !== 'ed25519') throw new Error('it names a second key beside a first key that is not Ed25519');
  return out;
}

/**
 * Whether a key history can be used, and what it says.
 *
 * Usable means: a format known here, about this issuer, well formed, its
 * current keys are exactly those in the issuer's own declaration, signed by every
 * current key whose method the caller relies on, and not older than one already seen.
 *
 * @param {object} history
 * @param {object} options
 * @param {string} options.provenanceId     The issuer, from its verified declaration
 * @param {string} options.publicKey        The first key that declaration names
 * @param {string|null} [options.secondPublicKey]  The second key it names, if any
 * @param {{ sequence: number, digest?: string }} [options.known]  What you kept from the last history you saw
 * @param {string[]} [options.distrust]
 * @param {boolean} [options.acceptLibrary]
 */
async function history_verifyKeyHistory(history, { provenanceId, publicKey, secondPublicKey = null, known, distrust, acceptLibrary = false } = {}) {
  const off = distrustSet(distrust);
  const no = (reason) => ({ usable: false, reason, keys: [], secondRequired: [], sequence: null, updatedAt: null });
  if (!isPlain(history)) return no('it is not a key history');
  if (!KNOWN_VERSIONS.includes(history.key_history)) return no(`its format, ${JSON.stringify(history.key_history ?? null)}, is not known to this version of the tool`);
  if (history.provenance_id !== provenanceId) return no('it is about another issuer');
  if (!Number.isInteger(history.sequence) || history.sequence < 1) return no('it has no sequence number');
  if (time(history.updated_at) === null) return no('it has no usable date');
  let keys;
  try { keys = await readKeys(history.keys); } catch (e) { return no(e.message); }
  const required = history.second_required ?? [];
  if ('second_required' in history && !Array.isArray(required)) return no('second_required is not a list');
  if (!required.every((r) => isPlain(r) && typeof r.kind === 'string' && r.kind && time(r.from) !== null)) return no('second_required is malformed');

  const first = keys.find((k) => k.role === 'first' && k.ended === null);
  const second = keys.find((k) => k.role === 'second' && k.ended === null) ?? null;
  if (first.publicKey !== publicKey) return no('the first key it calls current is not the one in the issuer\'s declaration');
  if (second && !secondPublicKey) return no('it calls a second key current, and the issuer\'s declaration names none');
  if ((second?.publicKey ?? null) !== (secondPublicKey ?? null)) return no('the second key it calls current is not the one in the issuer\'s declaration');
  if (second && (!isPlain(history.second_signature) || history.second_signature.key_fingerprint !== second.fingerprint || history.second_signature.algorithm !== second.algorithm) && !off.has(second.algorithm)) {
    return no('it lists a second key and is not signed by it');
  }

  let payload;
  try { payload = keyHistorySigningPayload(history); } catch (e) { return no(e.message); }
  const checked = [await checkOne({ role: 'first', algorithm: first.algorithm, publicKey: first.publicKey, signature: history.signature, keyFingerprint: first.fingerprint }, payload, off)];
  if (second) checked.push(await checkOne({ role: 'second', algorithm: second.algorithm, publicKey: second.publicKey, signature: history.second_signature?.signature, keyFingerprint: second.fingerprint }, payload, off));
  if (checked.some((c) => c.result === 'missing')) return no('a signature is missing');
  const v = overall(checked, { acceptLibrary });
  if (v.status !== 'valid') return no(v.status === 'unchecked' ? v.reason : 'its signature does not verify');

  if (known) {
    if (history.sequence < known.sequence) return no(`it is older than one already seen (${history.sequence}, seen ${known.sequence})`);
    if (history.sequence === known.sequence && known.digest && await keyHistoryDigest(history) !== known.digest) return no('it differs from one already seen under the same number');
  }
  return { usable: true, reason: null, keys, secondRequired: required.map((r) => ({ kind: r.kind, from: Date.parse(r.from) })), sequence: history.sequence, updatedAt: history.updated_at };
}

/** What the history says of a key at a date. `existedBefore`: outside evidence, if any, of when the document already existed. */
function history_keyStanding(issuer, role, fingerprint, issuedAt, existedBefore = null) {
  const k = issuer.keys.find((x) => x.role === role && x.fingerprint === fingerprint);
  if (!k) return 'unlisted';
  if (issuedAt < k.from || (k.to !== null && issuedAt > k.to)) return 'outside';
  // Whoever has a key has it in both the places it stood in.
  const stolen = issuer.keys.find((x) => x.fingerprint === fingerprint && x.ended === 'compromised');
  if (stolen) return existedBefore !== null && existedBefore < stolen.compromisedAt ? 'stolen-later' : 'stolen';
  return k.ended === null ? 'current' : 'earlier';
}

/**
 * Whether a missing second signature is to be passed over: only when every
 * second key the issuer had in use at that date is of a method the caller no
 * longer relies on. Read from the issuer's keys, never from the document.
 */
function history_secondWaived(issuer, issuedAt, distrust) {
  const inUse = issuer.keys.filter((k) => k.role === 'second' && issuedAt >= k.from && (k.to === null || issuedAt <= k.to)).map((k) => k.algorithm);
  return (inUse.length ? inUse : SECOND_KEY_ALGORITHMS).every((m) => distrust.has(m));
}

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











/** The only algorithm before spec 0.4, and the first key's whenever there are two. */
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
const SIGNATURE_COVERAGE = { '0.1': 'identity', '0.2': 'declaration', '0.3': 'declaration', '0.4': 'declaration' };

/**
 * Is this format version newer than the ones known here? A newer version is not
 * a bad document: it cannot be checked by this version of the tool, and saying
 * "invalid" would call a correct document a forgery.
 */
function isNewer(version, known) {
  const m = typeof version === 'string' ? /^(\d{1,4})\.(\d{1,4})$/.exec(version) : null;
  if (!m) return false;
  const rank = (v) => { const [a, b] = v.split('.').map(Number); return a * 10000 + b; };
  return Number(m[1]) * 10000 + Number(m[2]) > Math.max(...known.map(rank));
}
/** A method named by a document, and not supported here: nothing is known about the document, so nothing is said of it. */
const unsupported = (method) => `Could not be checked: the signature method ${method} is not supported by this version of the tool. ${UPDATE}`;
const UPDATE = 'Update this tool and check again; nothing was found wrong with the document itself.';

async function isEd25519PublicKey(publicKeyBase64) {
  try {
    await subtle().importKey('spki', fromBase64(publicKeyBase64), { name: 'Ed25519' }, false, ['verify']);
    return true;
  } catch { return false; }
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
  const digest = await signatures_subtle().digest('SHA-256', signatures_fromBase64(publicKeyBase64));
  return signatures_toHex(new Uint8Array(digest));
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
 * @param {string[]} [options.distrust]     Signature methods you no longer rely on. Signatures
 *        by them count for nothing: good, bad or missing.
 * @param {{ first: string, second?: string|null }} [options.acceptedKeys]  Fingerprints accepted
 *        earlier for this id; `continuity` then says how the present keys relate to them.
 * @param {object} [options.rotation]       The result of verifyNotice for a key-rotation, checked with the accepted keys
 * @param {boolean} [options.acceptLibrary] On Node before 24.6: let the checking library, which has had no
 *        independent audit, decide where nothing else shows that the document is genuine
 * @returns {Promise<{
 *   signed: boolean,
 *   valid: boolean,
 *   status: 'valid' | 'invalid' | 'unchecked',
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
    signed: false, valid: false, status: 'invalid', code: 'malformed', reason: null,
    provenanceId: null, publicKey: null, fingerprint: null, secondPublicKey: null, secondFingerprint: null,
    signatures: [], signedBy: null, continuity: null,
    location: 'unchecked', coverage: null, trustworthy: false,
  };
  const distrust = signatures_distrustSet(options.distrust);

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

  // Before anything else is judged: a newer format may have rules this version does not know.
  if (isNewer(declaration.provenance, Object.keys(SIGNATURE_COVERAGE))) {
    return { ...result, signed: signature !== null, status: 'unchecked', code: 'newer-format',
      reason: `Could not be checked: spec version ${declaration.provenance} is newer than this verifier. ${UPDATE}` };
  }

  // From 0.4 a declaration names its methods, and a later one may be named.
  const strange = declaration.provenance === '0.4' ? (0,mldsa/* unsupportedMethod */.Tj)([identity?.algorithm, identity?.second_key?.algorithm]) : null;
  if (strange) return { ...result, signed: signature !== null, status: 'unchecked', code: 'unsupported-method', reason: unsupported(strange) };

  if (!identity) return { ...result, code: 'unsigned', reason: 'No identity block' };
  if (!publicKey) return { ...result, reason: 'identity.public_key is missing' };

  const specVersion = typeof declaration.provenance === 'string' ? declaration.provenance : '0.1';
  const two = specVersion === '0.4';
  const algorithm = two ? identity.algorithm ?? ALGORITHM : String(identity.algorithm ?? ALGORITHM).toLowerCase();
  const alone = two && (0,mldsa/* isSecondMethod */.Ij)(algorithm);
  if (algorithm !== ALGORITHM && !alone) {
    return { ...result, reason: `Unsupported algorithm: ${identity.algorithm}` };
  }
  const kind = (0,mldsa/* algorithmOf */.Hy)(publicKey);
  if (!alone && (0,mldsa/* isSecondMethod */.Ij)(kind)) {
    return { ...result, reason: `identity.public_key is an ${mldsa/* METHODS */.J8[kind].name} key, and ${two ? 'identity.algorithm does not say so' : `that needs spec version 0.4; this declaration says ${specVersion}`}` };
  }
  if (alone && 'second_key' in identity) {
    return { ...result, reason: `A first key of ${mldsa/* METHODS */.J8[algorithm].name} has no second key beside it: with two keys, the first is Ed25519` };
  }

  try {
    if (alone) (0,mldsa/* secondPublicKeyBytes */.C$)(publicKey, algorithm);
    result.fingerprint = await keyFingerprint(publicKey);
  } catch {
    return { ...result, reason: alone ? `identity.public_key is not a valid ${mldsa/* METHODS */.J8[algorithm].name} key` : 'identity.public_key is not a valid Ed25519 key' };
  }

  const second = identity.second_key;
  if (second !== undefined) {
    if (!two) return { ...result, reason: `identity.second_key needs spec version 0.4; this declaration says ${specVersion}` };
    const why = second === null || typeof second !== 'object' || Array.isArray(second) ? 'must be an object'
      : !(0,mldsa/* isSecondMethod */.Ij)(second.algorithm) ? 'must name a method that a second key can have'
      : typeof second.public_key !== 'string' ? 'has no public_key'
      : !(typeof second.signature === 'string' && second.signature) && !distrust.has(second.algorithm) ? 'has no signature: once a second key is named, both signatures are required' : null;
    if (why) return { ...result, signed: signature !== null, reason: `identity.second_key ${why}` };
    try { (0,mldsa/* secondPublicKeyBytes */.C$)(second.public_key, second.algorithm); } catch { return { ...result, signed: signature !== null, reason: `identity.second_key.public_key is not a valid ${mldsa/* METHODS */.J8[second.algorithm].name} key` }; }
    result.secondPublicKey = second.public_key;
    result.secondFingerprint = await keyFingerprint(second.public_key);
  }

  // A key with no signature advertises which key to challenge later. It says
  // nothing about whether this file has been altered.
  if (!signature && !(two && second && distrust.has(ALGORITHM))) {
    return { ...result, code: 'unsigned', reason: 'identity.signature is absent — key advertised, file not attested' };
  }
  result.signed = true;

  if (!provenanceId && specVersion === '0.1') {
    // The 0.1 payload is built from provenance_id, so without it there is
    // nothing to verify. A 0.2 signature covers the whole declaration and does
    // not need it (though the location check still does).
    return { ...result, reason: 'provenance_id is required to verify a 0.1 signature' };
  }

  // What the signature covers depends on the spec version the declaration
  // declares, so the payload is built differently for each.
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

  const checked = [await signatures_checkOne({ role: 'first', algorithm, publicKey, signature, keyFingerprint: result.fingerprint }, payload, distrust)];
  if (second) checked.push(await signatures_checkOne({ role: 'second', algorithm: second.algorithm, publicKey: second.public_key, signature: second.signature, keyFingerprint: result.secondFingerprint }, payload, distrust));
  result.signatures = checked;
  const v = signatures_overall(checked, { noun: 'declaration', acceptLibrary: options.acceptLibrary === true });
  // Every key a passport names must have signed it, so an absent signature is never passed over here.
  if (v.status === 'valid' && checked.some((c) => !['verified', 'not-relied-on'].includes(c.result))) return { ...result, reason: 'A signature is missing: every key a declaration names must sign it' };
  result.status = v.status; result.code = v.code; result.signedBy = v.signedBy;
  if (v.status !== 'valid') {
    return { ...result, reason: checked[0].detail === 'malformed' ? 'identity.signature is malformed' : v.reason };
  }

  if (options.acceptedKeys) {
    const rotation = options.rotation?.provenanceId === provenanceId ? options.rotation : null;
    result.continuity = continuityOf(options.acceptedKeys, { first: result.fingerprint, second: result.secondFingerprint }, rotation, { distrust: options.distrust });
  }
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
 * How the keys a declaration names now relate to the keys a checker accepted
 * before. Separate from whether the signatures are good: a valid signature
 * says "these keys signed this", never "these are the same people as before".
 *
 *   'first-seen'    nothing was accepted before
 *   'same'          the same key or keys
 *   'second-added'  the same first key, with a second one beside it
 *   'rotated'       a rotation signed by every earlier key names exactly these
 *   'broken'        anything else, a second key taken away included
 *
 * A key of a method you no longer rely on vouches for no change: a second key
 * added beside it is 'broken', and so is a rotation that only such keys signed.
 *
 * What to do about 'broken' is the checker's own policy.
 *
 * @param {{ first: string, second?: string|null }|null} accepted  fingerprints
 * @param {{ first: string, second?: string|null }} present        fingerprints
 * @param {object} [rotation]  the result of verifyNotice for a key-rotation, checked with the accepted keys
 * @param {{ distrust?: string[] }} [options]  Signature methods you no longer rely on, as of now
 */
function continuityOf(accepted, present, rotation = null, { distrust } = {}) {
  const off = signatures_distrustSet(distrust);
  if (!accepted) return 'first-seen';
  const was = { first: accepted.first, second: accepted.second ?? null }, is = { first: present.first, second: present.second ?? null };
  if (was.first === is.first && was.second === is.second) return 'same';
  // A second key stands only beside an Ed25519 one, so that is the key that vouches for it.
  if (was.first === is.first && was.second === null) return off.has(ALGORITHM) ? 'broken' : 'second-added';
  const vouched = !off.size || rotation?.signatures?.some((s) => s.result === 'verified' && !off.has(s.algorithm));
  if (vouched && rotation?.valid && rotation.event === 'key-rotation' && rotation.keyFingerprint === was.first && (rotation.secondFingerprint ?? null) === was.second
      && rotation.newKeyFingerprint === is.first && (rotation.newSecondKeyFingerprint ?? null) === is.second) return 'rotated';
  return 'broken';
}

/**
 * The signature or signatures of one holder over one fixed text, for the
 * messages that keep their present form (challenges, revocations,
 * withdrawals). The key says which method it is. With a second key given, both
 * must be right.
 *
 * @throws {SecondKeyUnavailable} when this computer cannot check an ML-DSA signature, or only the
 *         library can and nothing else decides: that is not the same as "wrong", so it is never returned as false
 */
async function bothVerify(publicKey, signature, payload, options) {
  const distrust = distrustSet(options?.distrust);
  const { secondPublicKey, secondSignature, acceptLibrary = false } = options ?? {};
  const first = algorithmOf(publicKey) ?? ALGORITHM, second = secondPublicKey ? algorithmOf(secondPublicKey) : null;
  if (secondPublicKey && (first !== ALGORITHM || !isSecondMethod(second))) return false;
  const slots = [{ role: 'first', algorithm: first, publicKey, signature }, ...(secondPublicKey ? [{ role: 'second', algorithm: second, publicKey: secondPublicKey, signature: secondSignature }] : [])]
    .filter((s) => !distrust.has(s.algorithm));
  if (!slots.length || slots.some((s) => typeof s.signature !== 'string' || !s.signature)) return false;
  let text;
  try { text = payload(); } catch { return false; }
  const checked = [];
  for (const s of slots) checked.push(await checkOne(s, text, distrust));
  const alone = !acceptLibrary && libraryAlone(checked);
  if (checked.some((c) => c.result === 'wrong' && !(alone && isSecondMethod(c.algorithm)))) return false;
  const stopped = checked.find((c) => c.result === 'not-checked');
  if (stopped) { if (isSecondMethod(stopped.algorithm)) throw new SecondKeyUnavailable(stopped.detail === 'runtime' ? 'check' : 'failed', stopped.detail.replace('failed: ', '')); return false; }
  if (alone) throw new SecondKeyUnavailable('library-only');
  // Yes only when every signature asked for was found good; never because nothing was found wrong.
  return checked.every((c) => c.result === 'verified');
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
 * @param {object} [options]  For an agent with a second key: { secondPublicKey, secondSignature };
 *        both signatures must then be right. Also { distrust, acceptLibrary }. Throws
 *        SecondKeyUnavailable when an ML-DSA signature cannot be checked here.
 * @returns {Promise<boolean>}
 */
async function verifyAgentChallenge(publicKeyBase64, provenanceId, nonce, signatureBase64, options) {
  return bothVerify(publicKeyBase64, signatureBase64, () => challengePayload(provenanceId, nonce), options);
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
 * @param {object} [options]  For an agent with a second key: { secondPublicKey, secondSignature };
 *        both signatures must then be right. Also { distrust, acceptLibrary }. Throws
 *        SecondKeyUnavailable when an ML-DSA signature cannot be checked here.
 * @returns {Promise<boolean>}
 */
async function verifyAgentRevocation(publicKeyBase64, provenanceId, signatureBase64, options) {
  return bothVerify(publicKeyBase64, signatureBase64, () => revocationPayload(provenanceId), options);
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
  return `sha256:${signatures_toHex(new Uint8Array(await signatures_subtle().digest('SHA-256', bytes)))}`;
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
 * @param {string[]} [options.distrust]             Signature methods you no longer rely on
 * @param {boolean}  [options.acceptLibrary]        See verifyDeclaration
 * @param {{ first: string, second?: string|null }} [options.acceptedKeys]  Keys accepted before;
 *        a declaration whose keys do not continue them is refused
 * @param {object}   [options.rotation]             The result of verifyNotice for a key-rotation, checked with the accepted keys
 * @param {string}   [options.expectedFingerprint]  Key seen before; a different one is a rotation
 * @param {object}   [options.affiliation]  For agents whose location cannot be checked publicly
 *        (internal or private services): { attestation, issuerPublicKey, now? } — an
 *        `affiliation` attestation signed by the organisation that operates the agent. When
 *        valid and bound to this agent's id and key, it stands in for the location check.
 *        For an organisation with two keys, pass `issuer` (from readIssuer) or `issuerSecondPublicKey`.
 *        `vouchesFor` in the result is 'first-key' when the declaration carries a second key
 *        that the affiliation does not name.
 * @returns {Promise<{ allowed: boolean, reason: string | null, verification: object, anchor: 'location'|'affiliation'|null, vouchesFor?: 'first-key'|'every-key' }>}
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

  const verification = await verifyDeclaration(declaration, { retrievedFrom, distrust: options.distrust, acceptedKeys: options.acceptedKeys, rotation: options.rotation, acceptLibrary: options.acceptLibrary });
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
  let vouchesFor;
  if (!anchor && options.affiliation) {
    const why = await checkAffiliation(options.affiliation, verification, { distrust: options.distrust, acceptLibrary: options.acceptLibrary });
    if (typeof why === 'string') return refuse(why);
    anchor = 'affiliation';
    vouchesFor = why.vouchesFor;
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
  if (verification.continuity === 'broken') {
    return refuse('Declaration names other keys than those accepted before, and the earlier keys did not vouch for them');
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

  return { allowed: true, reason: null, verification, anchor, ...(vouchesFor ? { vouchesFor } : {}) };
}

async function checkAffiliation({ attestation, issuerPublicKey, issuerSecondPublicKey, issuer, now } = {}, verification, relied) {
  const r = await verifyAttestation(attestation, { issuerPublicKey, issuerSecondPublicKey, issuer, now, ...relied });
  if (!r.valid) return `Affiliation ${r.status}: ${r.reason}`;
  if (r.kind !== 'affiliation') return `Attestation is a ${r.kind}, not an affiliation`;
  if (r.subject?.provenance_id !== verification.provenanceId) {
    return 'Affiliation is for a different agent';
  }
  if (!verification.valid) return 'An affiliation covers a signed declaration only';
  if (attestation.claims?.subject_key_fingerprint !== verification.fingerprint) {
    return 'Affiliation vouches for a different key than this declaration uses';
  }
  // One that names a second key is about that key too: without it, the declaration has lost it.
  const named = attestation.claims?.subject_second_key_fingerprint ?? null;
  if (named && named !== verification.secondFingerprint) {
    return 'Affiliation vouches for a second key that this declaration does not carry';
  }
  return { vouchesFor: verification.secondFingerprint && !named ? 'first-key' : 'every-key' };
}

/** Attestation format versions this verifier understands. */
const ATTESTATION_VERSIONS = new Set(['0.1', '0.2']);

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

/** The method of a key in first place, read from the key itself. */
const firstKeyMethod = (publicKey) => { const m = publicKey ? algorithmOf(publicKey) : null; return isSecondMethod(m) ? m : ALGORITHM; };
/** Why an ML-DSA key cannot stand in first place here, or null. Older formats never had one, and beside a second key the first is Ed25519. */
const firstKeyProblem = (method, { format, reached, second }) => (method === ALGORITHM ? null
  : !reached ? `An ${METHODS[method].name} key signs these from format ${format} on, and this one is older`
  : second ? `A first key of ${METHODS[method].name} has no second key beside it: with two keys, the first is Ed25519` : null);

/** A `second_signature` member as formats 0.2 (attestation) and 0.3 (notice) carry it; a string says what is wrong with it. */
function readSecondSignature(v) {
  if (v === undefined) return null;
  if (v === null || typeof v !== 'object' || Array.isArray(v) || !isSecondMethod(v.algorithm)
    || !/^[0-9a-f]{64}$/.test(v.key_fingerprint ?? '') || typeof v.signature !== 'string' || !v.signature) return 'second_signature';
  return v;
}

/**
 * Whose signatures count for an issuer, and since when: its declaration
 * together with its key history. Give the result to verifyAttestation as
 * `issuer`. Offline: you fetch, this reads.
 *
 * An issuer that keeps a key history says so in its signed declaration
 * (`key_history`, a URL). That is what tells "never had one" from "cannot be
 * read just now": pass `keyHistory` when you have it, and otherwise
 * `keyHistoryProblem` saying why not. A history that exists and cannot be used
 * makes every answer about this issuer 'unchecked'.
 *
 * If you kept the issuer's keys from before, pass them as `acceptedKeys`, also
 * when it has no key history. When its present keys do not continue them, every
 * answer about this issuer is 'unchecked' too: `continuity` is then 'broken'.
 * To start again from what the issuer shows now is your decision: pass the new
 * fingerprints as accepted.
 *
 * @param {object} declaration  The issuer's declaration
 * @param {object} [options]
 * @param {string} [options.retrievedFrom]      Where it was fetched. Give it whenever you can.
 * @param {object} [options.keyHistory]         The parsed document found at `declaration.key_history`
 * @param {string} [options.keyHistoryProblem]  Why there is none, in words
 * @param {{ sequence: number, digest?: string }} [options.known]  What you kept from an earlier history
 * @param {{ first: string, second?: string|null }} [options.acceptedKeys]  Fingerprints of the keys you accepted for it before
 * @param {object} [options.rotation]           The result of verifyNotice for its key-rotation, checked with those keys
 * @param {string[]} [options.distrust]
 * @param {boolean} [options.acceptLibrary]     See verifyDeclaration
 */
async function readIssuer(declaration, { retrievedFrom, keyHistory, keyHistoryProblem, known, acceptedKeys, rotation, distrust, acceptLibrary } = {}) {
  const v = await verifyDeclaration(declaration, { retrievedFrom, distrust, acceptedKeys, rotation, acceptLibrary });
  const issuer = {
    status: v.status, code: v.code, reason: v.reason, provenanceId: v.provenanceId, location: v.location,
    publicKey: v.publicKey, fingerprint: v.fingerprint, secondPublicKey: v.secondPublicKey, secondFingerprint: v.secondFingerprint,
    continuity: v.continuity, history: 'none', historyReason: null, keys: [], secondRequired: [], sequence: null, historyUpdatedAt: null,
  };
  if (!v.valid) return issuer;
  if (v.location === 'mismatch') return { ...issuer, status: 'invalid', code: 'location', reason: 'the declaration was not served from the location its id names' };
  if (v.continuity === 'broken') return { ...issuer, status: 'unchecked', code: 'keys-changed', reason: 'the issuer\'s keys changed and nothing vouches for the new ones' };
  const unusable = (historyReason) => ({ ...issuer, history: 'unusable', historyReason });
  // A 0.1 signature covers the identity only, so it cannot vouch for a pointer.
  const pointer = v.coverage === 'declaration' ? declaration.key_history : undefined;
  if (pointer === undefined) {
    if (known) return unusable('this issuer published one before, and its declaration no longer names it');
    if (keyHistory !== undefined && keyHistory !== null) return unusable('the issuer\'s declaration does not name it');
    return issuer;
  }
  if (!keyHistoryLocation(declaration)) return unusable('the declaration points to it at an address that cannot be the issuer\'s');
  if (keyHistory === undefined || keyHistory === null) return unusable(keyHistoryProblem ?? 'it was not supplied');
  const h = await verifyKeyHistory(keyHistory, { provenanceId: v.provenanceId, publicKey: v.publicKey, secondPublicKey: v.secondPublicKey, known, distrust, acceptLibrary });
  if (!h.usable) return unusable(h.reason);
  return { ...issuer, history: 'usable', keys: h.keys, secondRequired: h.secondRequired, sequence: h.sequence, historyUpdatedAt: h.updatedAt };
}

/**
 * Where a declaration says its issuer's key history is, or null. Only https,
 * and for a domain id only that same host.
 *
 * @param {object} declaration
 * @returns {string|null}
 */
function keyHistoryLocation(declaration) {
  if (typeof declaration?.key_history !== 'string') return null;
  let url;
  try { url = new URL(declaration.key_history); } catch { return null; }
  if (url.protocol !== 'https:' || url.username || url.password) return null;
  const id = parseProvenanceId(declaration.provenance_id);
  if (id?.platform === 'domain' && url.host.toLowerCase() !== id.path.split('/')[0].toLowerCase()) return null;
  return url.href;
}

/**
 * Verify an attestation offline: a signed statement by a third party (the
 * issuer) about an agent (the subject).
 *
 * Pass `issuer` (from readIssuer) for the whole answer: which keys were the
 * issuer's at the date stated, and whether it requires two signatures. Pass
 * `issuerPublicKey` alone for a narrower one, "did this key sign it?" —
 * `scope` in the result says which question was answered. Nothing is fetched.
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
 * @param {object} [options.issuer]                 From readIssuer
 * @param {string} [options.issuerPublicKey]        Or: a key you hold for the issuer (Base64 SPKI DER)
 * @param {string} [options.issuerSecondPublicKey]  …and its second key. An attestation that carries two
 *        signatures is 'unchecked' when only one key is given: one key cannot vouch for two.
 * @param {string[]} [options.distrust]             Signature methods you no longer rely on
 * @param {boolean} [options.acceptLibrary]         See verifyDeclaration
 * @param {Date|number} [options.existedBefore]     Evidence of your own that this attestation already existed
 *        at that time, such as a time stamp you trust. Matters only when its key was later reported compromised.
 * @param {Date|number} [options.now]       Defaults to the current time
 * @returns {Promise<{
 *   status: 'valid'|'expired'|'not_yet_valid'|'invalid'|'unchecked',
 *   valid: boolean,
 *   code: string,
 *   reason: string | null,
 *   scope: 'issuer'|'supplied-key'|null,
 *   signatures: object[],
 *   signedBy: 'one'|'both'|'one-of-two'|null,
 *   earlierKey: boolean,
 *   stolenLater: boolean,
 *   kind: string | null,
 *   issuer: string | null,
 *   subject: object | null,
 *   validUntil: string | null
 * }>}
 */
async function verifyAttestation(attestation, options = {}) {
  const distrust = distrustSet(options.distrust);
  const out = (status, reason, extra = {}) => ({
    status,
    valid: status === 'valid',
    code: status === 'invalid' ? 'malformed' : status === 'unchecked' ? 'no-key' : 'ok',
    reason,
    scope: null,
    signatures: [],
    signedBy: null,
    earlierKey: false,
    stolenLater: false,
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
    return out('unchecked', isNewer(a.attestation, [...ATTESTATION_VERSIONS])
      ? `Could not be checked: attestation version ${a.attestation} is newer than this verifier. ${UPDATE}`
      : `Attestation version ${a.attestation ?? '(missing)'} is not known to this verifier`, { ...facts, code: 'newer-format' });
  }

  const strange = a.attestation === '0.2' ? unsupportedMethod([a.second_signature?.algorithm]) : null;
  if (strange) return out('unchecked', unsupported(strange), { ...facts, code: 'unsupported-method' });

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
  // Under a method that is not relied on, a missing signature is as good as any. Which method it is, the key says, below.
  const unsigned = typeof a.signature !== 'string' || !a.signature;
  if (unsigned && !(a.attestation === '0.2' && distrust.size)) missing.push('signature');
  const second = a.attestation === '0.2' ? readSecondSignature(a.second_signature) : a.second_signature === undefined ? null : 'second_signature (format 0.2 only)';
  if (typeof second === 'string') missing.push(second);
  if (missing.length) return out('invalid', `Missing or malformed: ${missing.join(', ')}`, facts);

  const issuedAt = parseTime(a.issued_at);
  const validUntil = parseTime(a.valid_until);
  if (issuedAt === null || validUntil === null) {
    return out('invalid', 'issued_at and valid_until must be RFC 3339 timestamps with an offset', facts);
  }
  if (validUntil <= issuedAt) return out('invalid', 'valid_until is not after issued_at', facts);

  const { issuer, issuerPublicKey, issuerSecondPublicKey } = options;
  const context = { noun: 'attestation', standing: {} };
  let firstKey = null, secondKey = null;
  if (issuer) {
    facts.scope = 'issuer';
    if (issuer.status !== 'valid') return out('unchecked', issuer.code === 'keys-changed' ? `Could not be checked: ${issuer.reason}` : `The issuer's own declaration does not check out: ${issuer.reason}`, { ...facts, code: 'issuer' });
    if (issuer.provenanceId !== facts.issuer) return out('invalid', 'Attestation names another issuer than the one supplied', { ...facts, code: 'key-not-issuers' });
    const existed = options.existedBefore === undefined || options.existedBefore === null ? null : Number(options.existedBefore);
    // With no usable history, only the keys in the declaration itself are known to be the issuer's.
    const known = issuer.history === 'usable' ? issuer.keys : [
      { role: 'first', publicKey: issuer.publicKey, fingerprint: issuer.fingerprint },
      ...(issuer.secondPublicKey ? [{ role: 'second', publicKey: issuer.secondPublicKey, fingerprint: issuer.secondFingerprint }] : []),
    ];
    const find = (role, fp) => {
      const k = known.find((x) => x.role === role && x.fingerprint === fp) ?? null;
      context.standing[role] = issuer.history === 'usable' ? keyStanding(issuer, role, fp, issuedAt, existed) : k ? 'current' : 'unlisted';
      return k?.publicKey ?? null;
    };
    firstKey = find('first', a.issuer.key_fingerprint);
    if (second) secondKey = find('second', second.key_fingerprint);
    context.history = issuer.history;
    context.historyReason = issuer.historyReason;
    context.secondRequired = issuer.secondRequired.some((r) => r.kind === a.kind && issuedAt >= r.from) && !secondWaived(issuer, issuedAt, distrust);
  } else {
    if (typeof issuerPublicKey !== 'string' || !issuerPublicKey) {
      return out('unchecked', 'No issuer public key supplied — the signature was not checked', facts);
    }
    facts.scope = 'supplied-key';
    let fingerprint;
    try {
      fingerprint = await keyFingerprint(issuerPublicKey);
    } catch {
      return out('unchecked', 'Issuer public key is not valid base64', facts);
    }
    if (fingerprint !== a.issuer.key_fingerprint) {
      return out('invalid', 'Attestation names a different issuer key than the one supplied', { ...facts, code: 'key-not-issuers' });
    }
    firstKey = issuerPublicKey;
    if (second && issuerSecondPublicKey) {
      let fp = null;
      try { strictBase64(issuerSecondPublicKey); fp = await keyFingerprint(issuerSecondPublicKey); } catch { /* reported below */ }
      if (fp !== second.key_fingerprint) return out('invalid', 'Attestation names a different second key than the one supplied', { ...facts, code: 'key-not-issuers' });
      secondKey = issuerSecondPublicKey;
    }
  }

  // The key says what its method is. A document that names another one could otherwise choose to have its signature passed over.
  if (secondKey && algorithmOf(secondKey) !== second.algorithm) return out('invalid', 'second_signature names another method than its key has', facts);

  let payload;
  try { payload = attestationSigningPayload(a); } catch (e) { return out('invalid', `Signature could not be checked: ${e.message}`, facts); }
  const firstMethod = firstKeyMethod(firstKey), wrongPlace = firstKeyProblem(firstMethod, { format: '0.2', reached: a.attestation === '0.2', second: Boolean(second) });
  if (wrongPlace) return out('invalid', wrongPlace, facts);
  if (unsigned && !distrust.has(firstMethod)) return out('invalid', 'Missing or malformed: signature', facts);
  const checked = [await checkOne({ role: 'first', algorithm: firstMethod, publicKey: firstKey, signature: a.signature, keyFingerprint: a.issuer.key_fingerprint }, payload, distrust)];
  if (second) checked.push(await checkOne({ role: 'second', algorithm: second.algorithm, publicKey: secondKey, signature: second.signature, keyFingerprint: second.key_fingerprint }, payload, distrust));
  facts.signatures = checked;
  // One supplied key cannot vouch for a record that two keys signed: a wrong first signature still says so, a right one is not the whole answer.
  if (!issuer && checked[1]?.detail === 'key') {
    if (checked[0].result === 'wrong') return out('invalid', 'Signature does not verify', { ...facts, code: 'wrong-signature' });
    return out('unchecked', 'It carries two signatures and only one key was supplied, so the second signature was not checked', { ...facts, code: 'second-key-needed' });
  }
  const v = overall(checked, { ...context, acceptLibrary: options.acceptLibrary === true });
  if (v.status !== 'valid') return out(v.status, v.reason, { ...facts, code: v.code });
  Object.assign(facts, { signedBy: v.signedBy, earlierKey: v.earlierKey, stolenLater: v.stolenLater });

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
 * @param {object} [options]  For an agent with a second key: { secondPublicKey, secondSignature };
 *        both signatures must then be right. Also { distrust, acceptLibrary }. Throws
 *        SecondKeyUnavailable when an ML-DSA signature cannot be checked here.
 * @returns {Promise<boolean>}
 */
async function verifyAttestationWithdrawal(issuerPublicKey, issuerId, attestationId, signatureBase64, options) {
  return bothVerify(issuerPublicKey, signatureBase64, () => attestationWithdrawalPayload(issuerId, attestationId), options);
}

const NOTICE_VERSIONS = new Set(['0.1', '0.2', '0.3']);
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
 * @param {string} [options.secondPublicKey]  Its second key, once you have accepted one: a notice
 *        without a second signature is then 'invalid', whatever its format
 * @param {string[]} [options.distrust]       Signature methods you no longer rely on
 * @param {boolean} [options.acceptLibrary]   See verifyDeclaration
 * @returns {Promise<{
 *   status: 'valid'|'invalid'|'unchecked',
 *   valid: boolean,
 *   reason: string | null,
 *   event: string | null,
 *   provenanceId: string | null,
 *   newKeyFingerprint: string | null,
 *   newSecondKeyFingerprint: string | null
 * }>}
 */
async function verifyNotice(notice, options = {}) {
  const distrust = distrustSet(options.distrust);
  const out = (status, reason, extra = {}) => ({
    status, valid: status === 'valid', code: status === 'invalid' ? 'malformed' : status === 'unchecked' ? 'no-key' : 'ok', reason,
    event: null, provenanceId: null, signatures: [], signedBy: null, keyFingerprint: null, secondFingerprint: null,
    newKeyFingerprint: null, newSecondKeyFingerprint: null, ...extra,
    // Who signed is said only of a notice that holds.
    ...(status === 'valid' ? {} : { signedBy: null, keyFingerprint: null, secondFingerprint: null }),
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
    return out('unchecked', isNewer(n.notice, [...NOTICE_VERSIONS])
      ? `Could not be checked: notice version ${n.notice} is newer than this verifier. ${UPDATE}`
      : `Notice version ${n.notice ?? '(missing)'} is not known to this verifier`, { ...facts, code: 'newer-format' });
  }
  const two = n.notice === '0.3';
  const strange = two ? unsupportedMethod([n.second_signature?.algorithm, n.claims?.new_second_key?.algorithm, ...(Array.isArray(n.claims?.new_key_proofs) ? n.claims.new_key_proofs.map((p) => p?.algorithm) : [])]) : null;
  if (strange) return out('unchecked', unsupported(strange), { ...facts, code: 'unsupported-method' });

  const missing = [];
  if (typeof n.id !== 'string' || !n.id) missing.push('id');
  if (!facts.event || !NOTICE_EVENTS.has(facts.event)) missing.push('event');
  if (!facts.provenanceId) missing.push('provenance_id');
  if (typeof n.key_fingerprint !== 'string') missing.push('key_fingerprint');
  if (parseTime(n.issued_at) === null) missing.push('issued_at');
  if (!n.claims || typeof n.claims !== 'object' || Array.isArray(n.claims)) missing.push('claims');
  const unsigned = typeof n.signature !== 'string' || !n.signature;
  if (unsigned && !(two && distrust.size)) missing.push('signature');
  const second = two ? readSecondSignature(n.second_signature) : n.second_signature === undefined ? null : 'second_signature (format 0.3 only)';
  if (typeof second === 'string') missing.push(second);
  if (facts.event === 'key-rotation' && typeof n.claims?.new_public_key !== 'string') missing.push('claims.new_public_key');
  // Dropping a second key is said out loud, never left to be inferred from silence.
  if (facts.event === 'key-rotation' && two && n.claims?.new_second_key === undefined) missing.push('claims.new_second_key (null when there is none)');
  if (missing.length) return out('invalid', `Missing or malformed: ${missing.join(', ')}`, facts);

  const { publicKey, secondPublicKey = null } = options;
  if (typeof publicKey !== 'string' || !publicKey) {
    return out('unchecked', 'No public key supplied — the signature was not checked', facts);
  }
  let fingerprint, secondFingerprint = null;
  const secondMethod = secondPublicKey ? algorithmOf(secondPublicKey) : second?.algorithm;
  try {
    fingerprint = await keyFingerprint(publicKey);
    if (secondPublicKey) { secondPublicKeyBytes(secondPublicKey, secondMethod); secondFingerprint = await keyFingerprint(secondPublicKey); }
  } catch {
    return out('unchecked', 'Public key is not valid base64', facts);
  }
  if (fingerprint !== n.key_fingerprint || (second && secondPublicKey && second.key_fingerprint !== secondFingerprint)) {
    return out('invalid', 'Notice names a different signing key than the one supplied', { ...facts, code: 'key-not-issuers' });
  }

  if (second && second.algorithm !== secondMethod) return out('invalid', 'second_signature names another method than its key has', facts);

  let payload;
  try { payload = noticeSigningPayload(n); } catch (e) { return out('invalid', `Signature could not be checked: ${e.message}`, facts); }
  const algorithm = firstKeyMethod(publicKey), wrongPlace = firstKeyProblem(algorithm, { format: '0.3', reached: two, second: Boolean(second || secondPublicKey) });
  if (wrongPlace) return out('invalid', wrongPlace, facts);
  if (unsigned && !distrust.has(algorithm)) return out('invalid', 'Missing or malformed: signature', facts);
  const checked = [await checkOne({ role: 'first', algorithm, publicKey, signature: n.signature, keyFingerprint: fingerprint }, payload, distrust)];
  if (second || secondPublicKey) {
    checked.push(await checkOne({ role: 'second', algorithm: secondMethod, publicKey: secondPublicKey, signature: second?.signature, keyFingerprint: secondFingerprint ?? second.key_fingerprint }, payload, distrust));
  }
  facts.signatures = checked;
  if (checked[1]?.detail === 'key') {
    if (checked[0].result === 'wrong') return out('invalid', 'Signature does not verify', { ...facts, code: 'wrong-signature' });
    return out('unchecked', 'It carries two signatures and only one key was supplied, so the second signature was not checked', { ...facts, code: 'second-key-needed' });
  }
  const v = overall(checked, { noun: 'notice', secondRequired: Boolean(secondPublicKey) && !distrust.has(secondMethod), acceptLibrary: options.acceptLibrary === true });
  if (v.status !== 'valid') {
    return out(v.status, v.code === 'second-missing' ? 'The agent has two keys and only one of them signed this notice' : v.reason, { ...facts, code: v.code });
  }
  Object.assign(facts, { signedBy: v.signedBy, keyFingerprint: fingerprint, secondFingerprint });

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
    // A rotation to something that is not a key would leave the agent unable to sign ever again.
    const newMethod = firstKeyMethod(n.claims.new_public_key);
    if (newMethod !== ALGORITHM) {
      const why = firstKeyProblem(newMethod, { format: '0.3', reached: two, second: n.claims.new_second_key !== null });
      if (why) return out('invalid', `claims.new_public_key: ${why}`, facts);
      try { secondPublicKeyBytes(n.claims.new_public_key, newMethod); } catch { return out('invalid', `claims.new_public_key is not a valid ${METHODS[newMethod].name} key`, facts); }
    } else if (!(await isEd25519PublicKey(n.claims.new_public_key))) {
      return out('invalid', 'claims.new_public_key is not an Ed25519 public key, so nothing could be signed with it', facts);
    }
    if (!two) return out('valid', null, { ...facts, newKeyFingerprint });
    const why = await checkNewKeys(n, { payload, old: [fingerprint, secondFingerprint], newKeyFingerprint });
    if (why.problem) return out(why.status, why.problem, { ...facts, code: why.code });
    return out('valid', null, { ...facts, newKeyFingerprint, newSecondKeyFingerprint: why.newSecondKeyFingerprint });
  }
  return out('valid', null, facts);
}

/** Format 0.3: every key that was not there before shows that somebody holds it, by signing the same notice. */
async function checkNewKeys(n, { payload, old, newKeyFingerprint }) {
  const bad = (problem, code = 'malformed', status = 'invalid') => ({ problem, code, status });
  const s = n.claims.new_second_key;
  let newSecondKeyFingerprint = null;
  if (s !== null) {
    if (typeof s !== 'object' || Array.isArray(s) || !isSecondMethod(s.algorithm)) return bad('claims.new_second_key is malformed');
    try { secondPublicKeyBytes(s.public_key, s.algorithm); newSecondKeyFingerprint = await keyFingerprint(s.public_key); } catch { return bad(`claims.new_second_key is not a valid ${METHODS[s.algorithm].name} key`); }
    // A key may move from second to first place, never back: one that did would have two periods in one place.
    if (newSecondKeyFingerprint === old[0]) return bad('claims.new_second_key is the key that was the only one until now; a second key must be a new one');
  }
  const proofs = n.claims.new_key_proofs ?? [];
  if (!Array.isArray(proofs)) return bad('claims.new_key_proofs is malformed');
  const fresh = [
    { fp: newKeyFingerprint, algorithm: firstKeyMethod(n.claims.new_public_key), publicKey: n.claims.new_public_key },
    ...(newSecondKeyFingerprint ? [{ fp: newSecondKeyFingerprint, algorithm: s.algorithm, publicKey: s.public_key }] : []),
  ].filter((k) => !old.includes(k.fp));
  if (proofs.length !== fresh.length) return bad('claims.new_key_proofs must hold one signature by each new key, and no other', 'new-key-proof');
  for (const k of fresh) {
    const proof = proofs.find((p) => p?.key_fingerprint === k.fp && p?.algorithm === k.algorithm);
    if (!proof || typeof proof.signature !== 'string') return bad('A new key has not signed the notice that introduces it', 'new-key-proof');
    // Asked of a distrusted method too: this shows that the key works, not that anybody is trusted.
    const r = await checkOne({ role: 'new', algorithm: k.algorithm, publicKey: k.publicKey, signature: proof.signature }, payload, new Set());
    if (r.result === 'not-checked') return bad(whyNotChecked(r), 'runtime', 'unchecked');
    if (r.result !== 'verified') return bad('A new key\'s signature on the notice that introduces it does not verify', 'new-key-proof');
  }
  return { problem: null, newSecondKeyFingerprint };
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
 * @param {{ distrust?: string[], acceptLibrary?: boolean }} [options]
 * @returns {Promise<{ valid: boolean, status: 'valid'|'invalid'|'unchecked', reason: string | null, declaration: object | null }>}
 */
async function openDeliveredDeclaration(notice, { distrust, acceptLibrary } = {}) {
  const fail = (reason) => ({ valid: false, status: 'invalid', reason, declaration: null });
  if (notice?.event !== 'declaration-published') return fail('Not a declaration-published notice');
  const declaration = notice?.claims?.declaration;
  if (!declaration || typeof declaration !== 'object') return fail('Notice does not carry a declaration');

  const v = await verifyDeclaration(declaration, { distrust, acceptLibrary });
  if (!v.valid) return { ...fail(`Delivered declaration did not verify: ${v.reason}`), status: v.status };
  if (v.coverage !== 'declaration') return fail('Delivered declaration must be spec 0.2, signed in full');
  if (v.provenanceId !== notice.provenance_id) return fail('Notice and declaration name different agents');

  let digest;
  try {
    digest = await declarationDigest(declaration);
  } catch (e) {
    return fail(`Delivered declaration cannot be digested: ${e.message}`);
  }
  if (digest !== notice.claims.declaration_digest) return fail('Delivered declaration does not match the digest the notice names');

  const n = await verifyNotice(notice, { publicKey: v.publicKey, secondPublicKey: v.secondPublicKey, distrust, acceptLibrary });
  if (!n.valid) return { ...fail(`Notice ${n.status}: ${n.reason}`), status: n.status };
  return { valid: true, status: 'valid', reason: null, declaration };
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
//# sourceMappingURL=904.index.js.map