"use strict";
exports.id = 891;
exports.ids = [891];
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

/***/ 4891:
/***/ ((__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) => {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   signNotice: () => (/* binding */ signNotice)
/* harmony export */ });
/* unused harmony exports generateProvenanceKeyPair, signChallenge, signRevocation, generateSecondKeyPair, publicKeyOf, signDeclarationWith, signAttestationWith, signNoticeWith, signKeyHistory, signAgentChallenge, signAgentRevocation, signDeclaration, signForProvenance, signAttestation, signAttestationWithdrawal */
/* harmony import */ var crypto__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(6982);
/* harmony import */ var _canonical_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(1044);
/* harmony import */ var _mldsa_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(3845);
/**
 * provenance-protocol — Key generation and signing utilities
 *
 * Agent operators use this to:
 *   1. Generate an Ed25519 keypair once (setup)
 *   2. Put the public key in PROVENANCE.yml under identity.public_key
 *   3. Keep the private key in their environment (never committed, never shared)
 *   4. Sign their declaration, and challenges from receiving systems at runtime
 *
 * Attesters (anyone issuing statements about other agents) use it to sign
 * attestations and withdrawals.
 *
 * Usage (one-time setup):
 *   import { generateProvenanceKeyPair } from 'provenance-protocol/keygen';
 *   const { publicKey, privateKey } = generateProvenanceKeyPair();
 *   // Add publicKey to your PROVENANCE.yml:
 *   //   identity:
 *   //     public_key: "<publicKey>"
 *   // Store privateKey as an environment variable: PROVENANCE_PRIVATE_KEY=<privateKey>
 *
 * Usage (runtime — proving key control to a caller):
 *   import { signAgentChallenge } from 'provenance-protocol/keygen';
 *   const signature = signAgentChallenge(process.env.PROVENANCE_PRIVATE_KEY, provenanceId, nonce);
 *
 * Note: This module uses Node.js built-in crypto. It is Node-only (not browser).
 * The verification side (verify.js) uses Web Crypto and works everywhere.
 */







/**
 * Generate a new Ed25519 keypair for use with Provenance identity.
 *
 * Run this once during agent setup. Add the public key to PROVENANCE.yml.
 * Store the private key securely as an environment variable.
 *
 * @returns {{ publicKey: string, privateKey: string }}
 *   publicKey  — base64-encoded SPKI DER. Goes in PROVENANCE.yml identity.public_key
 *   privateKey — base64-encoded PKCS8 DER. Store as PROVENANCE_PRIVATE_KEY env var
 *
 * Example:
 *   const { publicKey, privateKey } = generateProvenanceKeyPair();
 *   console.log('Add to PROVENANCE.yml:');
 *   console.log('identity:');
 *   console.log(`  public_key: "${publicKey}"`);
 *   console.log('\nStore as environment variable:');
 *   console.log(`PROVENANCE_PRIVATE_KEY=${privateKey}`);
 */
function generateProvenanceKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  return {
    publicKey: Buffer.from(publicKey).toString('base64'),
    privateKey: Buffer.from(privateKey).toString('base64'),
  };
}

/**
 * Sign a challenge from a receiving system — LEGACY, spec 0.1 form.
 *
 * Signs "<provenanceId>:<nonce>", which is indistinguishable from a revocation
 * when the nonce is "REVOKE". NEVER expose an endpoint that calls this with a
 * caller-supplied nonce: a stranger can use it to revoke your key. Use
 * `signAgentChallenge` instead.
 *
 * Call this when a receiving system sends you a nonce to prove your identity.
 * The signed message is always `${provenanceId}:${nonce}` — this binds the
 * signature to your specific identity and prevents replay attacks.
 *
 * @param {string} privateKeyBase64  Your PROVENANCE_PRIVATE_KEY (base64 PKCS8 DER)
 * @param {string} provenanceId     Your provenance ID, e.g. "provenance:github:alice/agent"
 * @param {string} nonce            The nonce sent by the receiving system
 * @returns {string}                Base64-encoded signature to return to the receiver
 *
 * Example:
 *   app.post('/prove-identity', (req, res) => {
 *     const { provenanceId, nonce } = req.body;
 *     const signature = signChallenge(
 *       process.env.PROVENANCE_PRIVATE_KEY,
 *       provenanceId,
 *       nonce
 *     );
 *     res.json({ signature });
 *   });
 */
function signChallenge(privateKeyBase64, provenanceId, nonce) {
  return signLegacy(privateKeyBase64, `${provenanceId}:${nonce}`, nonce === 'REVOKE' ? 'signAgentRevocation' : 'signAgentChallenge');
}

/**
 * Sign a revocation request — LEGACY, spec 0.1 payload "<provenanceId>:REVOKE".
 *
 * Kept for services that still accept it. Prefer `signAgentRevocation`: the
 * legacy form is the same shape as a legacy challenge, so any endpoint signing
 * challenges in that form also hands out revocations.
 *
 * @param {string} privateKeyBase64  Your current PROVENANCE_PRIVATE_KEY
 * @param {string} provenanceId     Your agent's Provenance ID
 * @returns {string}                Base64 signature, for whichever registry or
 *                                  attester you publish revocations to
 */
function signRevocation(privateKeyBase64, provenanceId) {
  return signChallenge(privateKeyBase64, provenanceId, 'REVOKE');
}

/**
 * Generate an ML-DSA key (FIPS 204). It is meant as a second key beside an Ed25519 one; it can also be the only key.
 * Needs Node 24.6 or later; throws SecondKeyUnavailable otherwise.
 *
 * @param {'ml-dsa-65'|'ml-dsa-87'} [algorithm]  Leave it out for the one new keys are made with
 * @returns {{ algorithm: string, publicKey: string, privateKey: string }}
 *   publicKey  — base64 SPKI DER. Goes in identity.second_key.public_key
 *   privateKey — base64 PKCS8 DER holding the 32-byte seed. Store as PROVENANCE_SECOND_PRIVATE_KEY
 */
function generateSecondKeyPair(algorithm = SECOND_KEY_ALGORITHM) {
  if (!isSecondMethod(algorithm)) throw new Error(`Not a method a second key can have: ${algorithm}`);
  if (!canSignSecond()) throw new SecondKeyUnavailable('sign');
  const pkcs8 = pkcs8FromSeed(randomBytes(32), algorithm);
  return { algorithm, publicKey: secondPublicFromPrivate(pkcs8), privateKey: Buffer.from(pkcs8).toString('base64') };
}

/**
 * The public half of a private key of either kind, as base64 SPKI DER.
 * @param {string} privateKeyBase64
 * @returns {{ algorithm: 'ed25519'|'ml-dsa-65'|'ml-dsa-87', publicKey: string, fingerprint: string }}
 */
function publicKeyOf(privateKeyBase64) {
  const der = Buffer.from(String(privateKeyBase64), 'base64');
  let algorithm, publicKey;
  const second = secondPrivateKeyMethod(der);
  if (second) {
    algorithm = second;
    publicKey = secondPublicFromPrivate(der);
  } else {
    let key;
    try { key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }); } catch { throw new Error('Not a base64 PKCS8 private key'); }
    if (key.asymmetricKeyType !== 'ed25519') throw new Error(`Not a key used here: ${key.asymmetricKeyType}`);
    algorithm = 'ed25519';
    publicKey = Buffer.from(createPublicKey(key).export({ type: 'spki', format: 'der' })).toString('base64');
  }
  return { algorithm, publicKey, fingerprint: createHash('sha256').update(Buffer.from(publicKey, 'base64')).digest('hex') };
}

/**
 * One key of either method, or two: Ed25519 first and ML-DSA second. `newer`: an ML-DSA key signs, so the document must be
 * of the format that has them.
 */
function pair({ firstPrivateKey, secondPrivateKey }) {
  const first = publicKeyOf(firstPrivateKey), second = secondPrivateKey ? publicKeyOf(secondPrivateKey) : null;
  if (second && first.algorithm !== 'ed25519') throw new Error('With two keys, the first is Ed25519 and the second is ML-DSA');
  if (second && !isSecondMethod(second.algorithm)) throw new Error('The second key must be an ML-DSA key');
  return { first, second, newer: Boolean(second) || isSecondMethod(first.algorithm) };
}
const omit = (o, ...keys) => Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));
const secondSignature = (second) => ({ algorithm: second.algorithm, key_fingerprint: second.fingerprint });

/**
 * Sign a whole declaration with every key it has, and return it signed.
 *
 * With an ML-DSA key, second or only, the result is spec 0.4; with Ed25519 alone it
 * keeps its version. The input is not changed.
 *
 * @param {{ firstPrivateKey: string, secondPrivateKey?: string|null }} keys
 * @param {object} declaration
 * @returns {object}
 */
function signDeclarationWith(keys, declaration) {
  const { first, second, newer } = pair(keys);
  const identity = { ...omit(declaration.identity ?? {}, 'signature', 'second_key'), public_key: first.publicKey, algorithm: first.algorithm };
  if (!second) {
    if (declaration.identity?.second_key) throw new Error('This declaration names a second key, so both keys must sign it');
    const d = { ...declaration, ...(newer ? { provenance: '0.4' } : {}), identity };
    return { ...d, identity: { ...identity, signature: _sign(keys.firstPrivateKey, declarationSigningPayload(d)) } };
  }
  const d = { ...declaration, provenance: '0.4', identity: { ...identity, second_key: { algorithm: second.algorithm, public_key: second.publicKey } } };
  const payload = declarationSigningPayload(d);
  return { ...d, identity: { ...identity, signature: _sign(keys.firstPrivateKey, payload), second_key: { ...d.identity.second_key, signature: _sign(keys.secondPrivateKey, payload) } } };
}

/**
 * Sign an attestation with every key the issuer has, and return it signed.
 * With an ML-DSA key, second or only, it becomes format 0.2. `issuer.key_fingerprint` is filled in.
 *
 * @param {{ firstPrivateKey: string, secondPrivateKey?: string|null }} keys
 * @param {object} attestation
 * @returns {object}
 */
function signAttestationWith(keys, attestation) {
  const { first, second, newer } = pair(keys);
  const a = { ...omit(attestation, 'signature', 'second_signature'), ...(newer ? { attestation: '0.2' } : {}), ...(second ? { second_signature: secondSignature(second) } : {}), issuer: { ...attestation.issuer, key_fingerprint: first.fingerprint } };
  return finish(keys, a, attestationSigningPayload(a), second);
}

/**
 * Sign a notice with every key the agent has, and return it signed. With an
 * ML-DSA key, second or only, it becomes format 0.3. For a rotation, `keys` are the OLD keys and
 * `newKeys` the private halves of the keys that were not there before: each
 * signs too, to show that it works.
 *
 * @param {{ firstPrivateKey: string, secondPrivateKey?: string|null }} keys
 * @param {object} notice
 * @param {string[]} [newKeys]
 * @returns {object}
 */
function signNoticeWith(keys, notice, newKeys = []) {
  const { first, second, newer } = pair(keys);
  const n = { ...omit(notice, 'signature', 'second_signature'), ...(newer || newKeys.length ? { notice: '0.3' } : {}), ...(second ? { second_signature: secondSignature(second) } : {}), key_fingerprint: first.fingerprint };
  if (newKeys.length) {
    const fresh = newKeys.map((k) => ({ key: k, ...publicKeyOf(k) }));
    n.claims = { ...notice.claims, new_key_proofs: fresh.map((k) => ({ algorithm: k.algorithm, key_fingerprint: k.fingerprint })) };
    const payload = noticeSigningPayload(n);
    n.claims.new_key_proofs = fresh.map((k) => ({ algorithm: k.algorithm, key_fingerprint: k.fingerprint, signature: _sign(k.key, payload) }));
  }
  return finish(keys, n, noticeSigningPayload(n), second);
}

/**
 * Sign a key history with every current key, and return it signed.
 *
 * @param {{ firstPrivateKey: string, secondPrivateKey?: string|null }} keys
 * @param {object} history
 * @returns {object}
 */
function signKeyHistory(keys, history) {
  const { second } = pair(keys);
  const h = { ...omit(history, 'signature', 'second_signature'), ...(second ? { second_signature: secondSignature(second) } : {}) };
  return finish(keys, h, keyHistorySigningPayload(h), second);
}

function finish(keys, document, payload, second) {
  return {
    ...document,
    signature: _sign(keys.firstPrivateKey, payload),
    ...(second ? { second_signature: { ...document.second_signature, signature: _sign(keys.secondPrivateKey, payload) } } : {}),
  };
}

/** The 0.1 texts. Whoever still reads them knows Ed25519 only, so an ML-DSA key is refused. */
function signLegacy(privateKeyBase64, message, instead) {
  const method = secondPrivateKeyMethod(Buffer.from(privateKeyBase64, 'base64'));
  if (method) throw new Error(`This 0.1 text is signed with Ed25519 only, and the key is ${METHODS[method].name}. Nothing was signed. Use ${instead}.`);
  return _sign(privateKeyBase64, message);
}

/** An ML-DSA key signs only in a format that has them: in an older one, every reader would call the result invalid. */
function needsFormat(privateKeyBase64, version, wanted, instead) {
  const method = (0,_mldsa_js__WEBPACK_IMPORTED_MODULE_2__/* .secondPrivateKeyMethod */ .Q6)(Buffer.from(privateKeyBase64, 'base64'));
  if (method && version !== wanted) throw new Error(`An ${_mldsa_js__WEBPACK_IMPORTED_MODULE_2__/* .METHODS */ .J8[method].name} key signs these from format ${wanted} on, and this one says ${JSON.stringify(version ?? null)}. Nothing was signed. ${instead} sets the format itself.`);
}

function _sign(privateKeyBase64, message) {
  const der = Buffer.from(privateKeyBase64, 'base64');
  if ((0,_mldsa_js__WEBPACK_IMPORTED_MODULE_2__/* .secondPrivateKeyMethod */ .Q6)(der)) return (0,_mldsa_js__WEBPACK_IMPORTED_MODULE_2__/* .signSecond */ .GW)(der, Buffer.from(message, 'utf8'));
  const privateKey = (0,crypto__WEBPACK_IMPORTED_MODULE_0__.createPrivateKey)({
    key: Buffer.from(privateKeyBase64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  return (0,crypto__WEBPACK_IMPORTED_MODULE_0__.sign)(null, Buffer.from(message, 'utf8'), privateKey).toString('base64');
}

/**
 * Prove live control of a key against a nonce — domain-separated form.
 *
 * Use this for any endpoint a stranger can call. The legacy `signChallenge`
 * signs "<provenanceId>:<nonce>", which is the same shape as a revocation with
 * nonce "REVOKE" — so exposing that publicly lets a caller obtain a valid
 * revocation signature for your own key and revoke you. This form cannot be
 * confused with a revocation or a declaration whatever nonce is supplied.
 *
 * @param {string} privateKeyBase64
 * @param {string} provenanceId
 * @param {string} nonce            Single-use and unpredictable
 * @returns {string}                Base64 signature
 */
function signAgentChallenge(privateKeyBase64, provenanceId, nonce) {
  return _sign(privateKeyBase64, challengePayload(provenanceId, nonce));
}

/**
 * Revoke a provenance id — domain-separated form.
 *
 * Takes no caller-supplied input, so it cannot be produced by a challenge
 * endpoint however it is called.
 *
 * @param {string} privateKeyBase64
 * @param {string} provenanceId
 * @returns {string}                Base64 signature
 */
function signAgentRevocation(privateKeyBase64, provenanceId) {
  return _sign(privateKeyBase64, revocationPayload(provenanceId));
}

/**
 * Sign a whole declaration — spec 0.2.
 *
 * Covers every field, so deleting a constraint or adding a capability breaks
 * the signature. `signForProvenance` (spec 0.1) covers only the identity and
 * key, which leaves the rest of the declaration unprotected; prefer this.
 *
 * Signs the canonical form of the PARSED declaration, so reformatting the file
 * does not invalidate the signature.
 *
 * @param {string} privateKeyBase64  Base64 PKCS8 DER private key
 * @param {object} declaration       Parsed declaration; identity.signature is ignored
 * @returns {string}                 Base64 signature — put it in identity.signature
 */
function signDeclaration(privateKeyBase64, declaration) {
  needsFormat(privateKeyBase64, declaration?.provenance, '0.4', 'signDeclarationWith');
  return _sign(privateKeyBase64, declarationSigningPayload(declaration));
}

/**
 * Sign your PROVENANCE.yml identity claim — LEGACY, spec 0.1.
 *
 * Covers only the identity and key, not the rest of the declaration. Use
 * `signDeclaration` for new declarations.
 *
 * Call this once after generating your keypair to produce the `identity.signature`
 * value that goes into PROVENANCE.yml. The signature proves you control the private
 * key that matches the public key in the file.
 *
 * The signed message is `${provenanceId}:${publicKeyBase64}` — this binds the key
 * pair to your specific Provenance ID, preventing key reuse across identities.
 *
 * @param {string} privateKeyBase64  Your PROVENANCE_PRIVATE_KEY (base64 PKCS8 DER)
 * @param {string} provenanceId     Your agent's Provenance ID, e.g. "provenance:github:alice/agent"
 * @param {string} publicKeyBase64  The public key you're registering (base64 SPKI DER)
 * @returns {string}                Base64-encoded signature — put this in identity.signature
 *
 * Example (one-time setup):
 *   import { generateProvenanceKeyPair, signForProvenance } from 'provenance-protocol/keygen';
 *   const { publicKey, privateKey } = generateProvenanceKeyPair();
 *   const id = 'provenance:github:your-org/your-agent';
 *   const signature = signForProvenance(privateKey, id, publicKey);
 *   console.log('Add to PROVENANCE.yml:');
 *   console.log('identity:');
 *   console.log(`  public_key: "${publicKey}"`);
 *   console.log(`  signature: "${signature}"`);
 */
function signForProvenance(privateKeyBase64, provenanceId, publicKeyBase64) {
  return signLegacy(privateKeyBase64, `${provenanceId}:${publicKeyBase64}`, 'signDeclarationWith');
}

/**
 * Sign an attestation — a statement you, as issuer, make about another agent.
 *
 * Covers every field except `signature`. Set `issuer.key_fingerprint` to the
 * fingerprint of the key you sign with (`keyFingerprint` in ./verify.js), or
 * no verifier will accept it.
 *
 * @param {string} privateKeyBase64  Issuer's base64 PKCS8 DER private key
 * @param {object} attestation       Attestation; any existing signature is ignored
 * @returns {string}                 Base64 signature — put it in `signature`
 */
function signAttestation(privateKeyBase64, attestation) {
  needsFormat(privateKeyBase64, attestation?.attestation, '0.2', 'signAttestationWith');
  return _sign(privateKeyBase64, attestationSigningPayload(attestation));
}

/**
 * Withdraw an attestation you issued, before its validity window ends.
 * Publish the result at the attestation's `status_url`.
 *
 * @param {string} privateKeyBase64
 * @param {string} issuerId        Your provenance id, as in issuer.provenance_id
 * @param {string} attestationId   The attestation's id
 * @returns {string}               Base64 signature
 */
function signAttestationWithdrawal(privateKeyBase64, issuerId, attestationId) {
  return _sign(privateKeyBase64, attestationWithdrawalPayload(issuerId, attestationId));
}

/**
 * Sign a notice — a statement the operator makes about its own agent: a
 * declaration published, a release shipped, a key rotated, an incident.
 *
 * Signed with the agent's own key, except `key-rotation`, which is signed
 * with the OLD key so that the new key arrives vouched for by the one a
 * watcher already trusts.
 *
 * @param {string} privateKeyBase64
 * @param {object} notice   Any existing signature is ignored
 * @returns {string}        Base64 signature — put it in `signature`
 */
function signNotice(privateKeyBase64, notice) {
  needsFormat(privateKeyBase64, notice?.notice, '0.3', 'signNoticeWith');
  return _sign(privateKeyBase64, (0,_canonical_js__WEBPACK_IMPORTED_MODULE_1__/* .noticeSigningPayload */ .MI)(notice));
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


/***/ })

};
;
//# sourceMappingURL=891.index.js.map