// Independent check of the decision-hash v3 and v4 vectors (one file per run; the tag is in the file): the RFC 8785 author's JavaScript canonicalize
// (vendored, tests only) and Node's crypto. Prints one JSON line; exit 1 on any disagreement.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import canonicalize from './canonicalize/canonicalize.js';

const data = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const failures = [];
let checked = 0;
for (const v of data.vectors) {
  const body = { ...v.body };
  delete body.decision_hash;
  const c = canonicalize(body);
  const h = data.tag + ':sha256:' + createHash('sha256')
    .update(Buffer.concat([Buffer.from(data.tag, 'utf8'), Buffer.from([0]), Buffer.from(c, 'utf8')])).digest('hex');
  if (c !== v.canonical_utf8) failures.push({ name: v.name, what: 'canonical', got: c });
  if (h !== v.decision_hash || h !== v.body.decision_hash) failures.push({ name: v.name, what: 'hash', got: h });
  checked++;
}
// what JavaScript itself can refuse: a lone surrogate (JSON.parse accepts duplicate keys and big integers)
let refused = 0;
for (const bad of data.invalid.filter(b => b.name === 'lone surrogate')) {
  const body = JSON.parse(Buffer.from(bad.json_base64, 'base64').toString('utf8'));
  try { canonicalize(body); failures.push({ name: bad.name, what: 'accepted' }); } catch (e) { refused++; }
}
console.log(JSON.stringify({ node: process.version, checked, refused, failures }));
process.exit(failures.length ? 1 : 0);
