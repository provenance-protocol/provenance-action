// Passports with two keys, through the built action. The runner declared in action.yml is Node 24, so this needs it: on an
// older Node only "could not be checked" can be tested, and the summary says so.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stringify } from 'yaml';
import { canSignSecond, generateProvenanceKeyPair, generateSecondKeyPair, signDeclarationWith } from 'provenance-protocol/keygen';
import { SECOND_KEY_ALGORITHMS } from 'provenance-protocol/verify';

let passed = 0, failed = 0;
const t = (name, ok, why = '') => { if (ok) passed++; else { failed++; console.log(`FAIL ${name}  ${String(why).slice(-500)}`); } };
const dir = mkdtempSync(join(tmpdir(), 'action2-')), native = canSignSecond(), REPO = 'alice/agent';
export function run(declaration, env = {}) {
  const file = join(dir, `${Math.random().toString(36).slice(2)}.yml`), out = `${file}.out`;
  writeFileSync(file, typeof declaration === 'string' ? declaration : stringify(declaration)); writeFileSync(out, '');
  const r = spawnSync(process.execPath, ['dist/index.js'], { encoding: 'utf8', env: { ...process.env, 'INPUT_FILE-PATH': file, 'INPUT_CHECK-CODE': 'off', GITHUB_OUTPUT: out, GITHUB_REPOSITORY: REPO, ...env } });
  const text = readFileSync(out, 'utf8'); const output = (n) => new RegExp(`${n}<<(\\S+)\\n([\\s\\S]*?)\\n\\1`).exec(text)?.[2] ?? null;
  return { failed: r.status !== 0, log: r.stdout + r.stderr, output };
}
t('action.yml asks for Node 24', /using: 'node24'/.test(readFileSync('action.yml', 'utf8')));
const base = { provenance: '0.2', name: 'Agent', description: 'Does things.', provenance_id: `provenance:github:${REPO}`, constraints: ['no:pii'] };
const a = generateProvenanceKeyPair(), one = signDeclarationWith({ firstPrivateKey: a.privateKey }, base);
let r = run({ ...one, provenance: '0.9' }); t('a newer format: said, not called invalid', !r.failed && r.output('signature') === 'unchecked' && /could not be checked/.test(r.log) && !/does not verify/.test(r.log), r.log);
r = run({ ...one, provenance: '0.9' }, { 'INPUT_REQUIRE-SIGNATURE': 'true' }); t('…and it fails a build that requires a signature', r.failed, r.log);
{ const later = { ...one, provenance: '0.4', identity: { ...one.identity, second_key: { algorithm: 'slh-dsa-128s', public_key: 'AAAA', signature: 'AAAA' } } };
  r = run(later); t('a method it does not support: said, not called invalid', !r.failed && r.output('signature') === 'unchecked' && /slh-dsa-128s is not supported/.test(r.log) && !/does not verify/.test(r.log), r.log);
  r = run(later, { 'INPUT_REQUIRE-SIGNATURE': 'true' }); t('…and it fails a build that requires a signature', r.failed, r.log); }
{ const strange = run({ ...one, identity: { ...one.identity, algorithm: 'rsa' } }, { 'INPUT_VERIFY-SIGNATURE': 'false' }); t('a method it does not know is named, with those it knows', /"rsa" is not known to this action\. It knows ed25519, ml-dsa-65, ml-dsa-87/.test(strange.log), strange.log); }
if (native) for (const method of SECOND_KEY_ALGORITHMS) {
  const b = generateSecondKeyPair(method), two = signDeclarationWith({ firstPrivateKey: a.privateKey, secondPrivateKey: b.privateKey }, base);
  r = run(two); t('two keys: both checked', !r.failed && r.output('signature') === 'declaration' && /both signatures verify and cover the whole declaration \(Ed25519 and ML-DSA-(65|87)\)/.test(r.log) && !/not known to this action/.test(r.log), r.log);
  r = run({ ...two, constraints: [] }); t('two keys, edited after signing: invalid', r.failed && r.output('signature') === 'invalid', r.log);
  const { signature: _s, ...half } = two.identity.second_key;
  r = run({ ...two, identity: { ...two.identity, second_key: half } }); t('second signature missing: invalid', r.failed && /both signatures are required/.test(r.log), r.log);
  r = run(stringify(two).replace('name: Agent', 'name: Agent\nname: Other')); t('a field named twice: refused', r.failed, r.log);
  const { signature: _t, ...unsigned } = two.identity;
  r = run({ ...two, identity: { ...unsigned, second_key: half } }); t('left unsigned for the service to sign: passes with a warning', !r.failed && r.output('signature') === 'none', r.log);
  /* RELEASE */
  r = run(two, { 'INPUT_RELEASE-PRIVATE-KEY': a.privateKey, 'INPUT_RELEASE-VERSION': '1.0.0' }); t('no release notice by one key of two', r.failed && !r.output('release-notice') && /second key/.test(r.log), r.log);
  /* END */
  const sole = signDeclarationWith({ firstPrivateKey: b.privateKey }, base);
  r = run(sole); t(`${method} alone: checked, no warning about the method`, !r.failed && r.output('signature') === 'declaration' && r.log.includes(`covers the whole declaration (${method.toUpperCase()})`) && !/algorithm|non-standard/.test(r.log), r.log);
  r = run({ ...sole, constraints: [] }); t('…edited after signing: invalid', r.failed && r.output('signature') === 'invalid', r.log);
  r = run(sole, { 'INPUT_RELEASE-VERSION': '1.0.0', 'INPUT_RELEASE-PRIVATE-KEY': b.privateKey }); t('…a release notice: refused, with what to do', r.failed && /signs release notices with Ed25519 only. No notice was issued. Use a later version/.test(r.log) && !r.output('release-notice'), r.log);
}
console.log(`${passed} passed, ${failed} failed${native ? '' : `; two-key passports were NOT RUN on ${process.version}`}`);
process.exit(failed ? 1 : 0);
