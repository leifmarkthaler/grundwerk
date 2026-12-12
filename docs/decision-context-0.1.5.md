# Grundwerk 0.1.5 - operation-bound decisions (approved design)

**Status:** approved by the owner on 2026-12-12, including all seven open points of section 9, with the auditor's conditions A-F (claude-auditor-1 `reviews/2026-12-12-grundwerk-0.1.5-design-review.md`) and the owner's requirements G-J (`briefs/2026-12-12-grundwerk-0.1.5-implementation-prompt.md`). The acceptance criteria GW-C1 to GW-C8 are frozen (`reviews/2026-12-12-grundwerk-0.1.5-acceptance-criteria.md`) and take precedence over this text. The normative specification of v4 is `docs/decision-hash.md`.

Conditions, in short: A bounds normative and frozen with the tag, invalid vectors published; B refused characters as explicit code-point ranges, no Unicode-category rule; C context and nonce never evaluated; D the echo is canonical, callers compare JCS(sent) == JCS(echoed); E decisions, context and nonce neither stored nor logged, diagnostics do not disclose them; F decision_hash defaults to v4; G the decision holds a deep, immutable snapshot of the context; H request size bounded before parsing, excessive nesting refused safely; I the client accepts a bound answer only with a valid v4 hash, canonical context equality and exact nonce equality - also for evidence attached to exceptions; J depth counts objects and arrays, the top-level object is 1, at most 4.

---

Brief: claude-auditor-1 `briefs/2026-12-12-grundwerk-decision-context-prompt.md` (at `adf6ffe`;
required reading at `e3455ce` or later present). Baseline: `v0.1.4` = `e38ac93`, main clean.
Owner decision D1; version 0.1.5 (owner). Nothing implemented until approved.

## 1. Request (5.1)

- `Authority.decide_for(requester, credential, scope, roles, context=None, nonce=None)`
- `Authority.check(credential, scope, roles, context=None, nonce=None)` - **yes, for symmetry**
  (auditor's recommendation). `check` has no HTTP endpoint today and gets none (no new capability).
- `POST /v1/decisions`: two optional body fields `context` and `nonce`.
- `Client.decide(...)` and `AsyncClient.decide(...)`: keyword arguments `context=None, nonce=None`.
- The two are independent (either may be given alone). Gleitzeit will always send both.

## 2. Context (5.2)

`null` (absent) or a JSON **object** at the top level. Proposed bounds:

| Rule | Bound |
|---|---|
| Canonical size | at most **4096 bytes** of RFC 8785 output (UTF-8) |
| Nesting depth | at most **4** (the top-level object is depth 1) |
| Keys | at most **32** per object, **64** in the whole context; each `[a-z0-9_.-]{1,64}` (ASCII, fullmatch) |
| Arrays | at most **32** elements |
| Strings | at most **512** code points; valid Unicode (no lone surrogates); **no Cc characters** (C0, DEL, C1) - other characters opaque and byte-exact, no normalization |
| Numbers | **integers only**, within ±(2^53−1). No floats, also not integral ones like `1.0` (justification for none: Gleitzeit's context is ids, digests and counters) |
| Other types | `true`, `false`, `null` |

A Gleitzeit context (action, resource, run up to 128 characters, task, attempt, input and definition
digests, initiator, delegation reference) fits in well under 1 KiB.

Note on `-0`: as a JSON integer literal it is the integer 0 (canonical `0`); `-0.0` is a float and
refused. The vectors cover both.

**Parsing boundary.** `/v1/decisions` reads its body with `hashing.strict_loads` (duplicate keys,
NaN/Infinity and overflowing numbers refused) before the request model, so the context is never
parsed by a lenient JSON reader first. In Python, `context` must be a `dict` with `str` keys,
values `dict`, `list`, `str`, `int` (not `bool` counted as int), `bool`, `None` - tuples, floats,
other types refused.

**Refusal.** Invalid context or nonce raises `ValueError` before any transaction, in `check` and
`decide_for` alike. HTTP: 400 (or 422 from the request model). Never a decision of any outcome,
never coerced, truncated or normalized.

## 3. Nonce (5.3)

- **base64url without padding, 22 to 64 characters**: `[A-Za-z0-9_-]{22,64}` (fullmatch). 22
  characters carry 132 bits, so the format admits at least 128 bits; `secrets.token_urlsafe(16)` and
  `(32)` produce valid nonces.
- Grundwerk checks the **format only**. It cannot check randomness; generating at least 128 random
  bits is the caller's duty.
- **Single use is the caller's duty.** Grundwerk stores no nonce and refuses no repeat: the same
  nonce in two requests gives two decisions. Gleitzeit marks a nonce consumed atomically with
  admission (architecture rev1 §5). Not proposing a Grundwerk nonce store (unbounded state, and it
  would not replace Gleitzeit's atomic consumption anyway).

## 4. Echo and semantics (5.4)

- Every decision body has the keys `context` and `nonce` - the parsed value exactly as received
  (canonical form: JCS), or `null` - for **every outcome**: allowed, denied, unauthenticated,
  unavailable, and the requester-refusal decisions that `decide_for` attaches to `NotAuthorized`
  (HTTP 401/403 bodies).
- **`unavailable` over HTTP - one choice to make.** Today `/v1/decisions` answers an `unavailable`
  decision with 503 and only a reason (the client raises `Unavailable`), and store failures inside
  `decide_for` raise before any decision exists. Proposal: the 503 body also carries the decision when
  there is one (recovery pending), and the client attaches it to the `Unavailable` it raises
  (`e.decision`). The client still raises: an unavailable answer is never an authorization outcome.
  Alternative: leave 503 as it is (the Python API's `check` returns the echoed `unavailable`
  decision either way). **Recommended: carry it.**
- **What a decision attests:** requester Q (for `decide_for`) asked about credential X, with context C
  and nonce N; Grundwerk authenticated X as principal P and decided outcome O for roles R on scope S,
  at store state (authority, store, generation, revision), at time T on Grundwerk's clock.
- **What it does not attest:** that C is true (a run, task or attempt exists; a digest matches
  anything), that N is random or unused, that the decision is still current, or that a Grundwerk
  authority issued it (the hash is content consistency; signing is out of scope).
- **Freshness:** the decision reflects the store at its recorded revision; a revocation committed at
  a later revision is not reflected. Whether a committed revocation survives a crash depends on Redis
  persistence (`appendfsync always` recommended where revocations matter - `grundwerk doctor` warns
  otherwise; docs/identity.md).

## 5. Hash version (5.5)

- Tag `grundwerk:decision:v4`; identifier `grundwerk:decision:v4:sha256:<64 lowercase hex>` over
  `tag || 0x00 || JCS(body without decision_hash)` - the v3 construction with its own tag.
- **All new decisions are v4**, with `context` and `nonce` always present (`null` when not given) -
  the auditor's recommendation: one rule, no decision whose version depends on its input.
- **Verification of v4** additionally requires both keys present and their values valid under the
  bounds above; a v4 body without them, or with an invalid context, does not verify.
- **v2 and v3 unchanged** - same code path, same result for every input as in 0.1.4. Separation does
  not rest on an added structural check: the tag is inside the hashed bytes, so one body and one
  digest cannot satisfy two versions (relabelling a hash's prefix changes the tag). Tests show that a
  v4 body relabelled as v3, and a v3 body relabelled as v4, do not verify.
- `decision_hash(body, version="v4")` (default changes from v3 to v4), `decision_hash_version`
  returns "v4"/"v3"/"v2"/None, `verify_decision` dispatches strictly.

## 6. Compatibility (6)

- v2 and v3 vectors and historical decisions verify unchanged; their test files are not edited.
- **A client of 0.1.4 or older** talking to a 0.1.5 server: it receives v4 decisions. It still
  builds a `Decision` (unknown fields are kept in `received`, `allowed` works), but
  `hashing.verify_decision(d.received)` returns **False** - v4 is an unknown version there (strict
  dispatch). It cannot send context or nonce. A Gleitzeit pinned to 0.1.4 that verifies decisions
  would therefore fail closed; one that does not verify would act on unverifiable decisions -
  hence 0.1.5 is the minimum for Gleitzeit 0.6.0 (V6-B1 pins it). Gleitzeit 0.5.9 does not consume
  decisions.
- A 0.1.5 client talking to a 0.1.4 server: v3 decisions without the fields; passing context or
  nonce then has no effect on the answer - the client **refuses** such an answer (context/nonce sent
  but not echoed exactly) as `Unavailable`, rather than return an unbound decision.
- Existing callers passing nothing: v4 decisions with `context: null, nonce: null`.
- No change to store schema, policy/principal/descriptor digests, backups, generations, revisions.

## 7. Tests (7)

`test_defect_*` (fail on v0.1.4, run in a separate worktree) and `test_kept_*` (pass on both), as in
0.1.4.

- **Vectors** `tests/vectors/decision-hash-v4.json`, generated by a script that uses `rfc8785` and
  `hashlib` only (no grundwerk), checked in Node by the vendored `canonicalize` (`tests/js`,
  extended to v4): nested context; keys at the bounds of the set (`a`, `.`, 64 characters, `0-9_.-`);
  non-BMP strings; `-0` as integer; ±(2^53−1); null context and nonce; maximum canonical size
  (4096 bytes exactly); one per outcome. Invalid vectors: float, 2^53, depth 5, 4097 bytes, a key
  with an upper-case letter or 65 characters, a control character, a lone surrogate, a nonce of 21
  characters or with `+`/`=`.
- **Refusals:** every bound and type rule, through `check`, `decide_for`, HTTP and both clients;
  each refusal is an error (ValueError / 400 / 422), and no transaction ran (store revision and log
  unchanged).
- **Echo:** byte-exact (JCS) for every outcome, including the requester-refusal decisions;
  swapping context or nonce between two decisions breaks verification.
- **Version separation:** relabelled prefixes and changed tags fail; v4 without the keys fails.
- **Client:** strict parsing of v4 answers; `received` exact; `verify_decision(d.received)`; the
  not-echoed answer refused.
- **Unchanged:** v2/v3 vectors, the 0.1.3 legacy store, backup/restore, full suite, Docker
  isolation, clean-wheel suite, and a v0.1.4 client against the new server (verification False,
  as documented).

## 8. Documentation (8)

`docs/decision-hash.md` (v4, bounds, semantics, single-use division, compatibility),
`docs/identity.md` (decisions), README, CHANGELOG. No mention of 0.2 as planned.

## 9. Open points for approval

1. `check` gets context and nonce (proposed: yes; no new HTTP endpoint).
2. All new decisions v4 with null fields (proposed: yes).
3. The bounds in §2 (4096 bytes, depth 4, 32/64 keys, 32 elements, 512 code points, no Cc, integers only).
4. Nonce: base64url unpadded, 22-64 characters, format only.
5. 503 carries the `unavailable` decision and the client attaches it to `Unavailable` (proposed: yes).
6. The 0.1.5 client refuses an answer that does not echo the context/nonce it sent (proposed: yes).
7. `/v1/decisions` parses its body with `strict_loads` (proposed: yes).
