# 10 Billion Accounts — Username/Email Uniqueness

**Author:** Akash Dudhbhate
**Challenge:** Rover system-design challenge, option 1
**Companion:** `prototype/uniqueness.py` + tests + benchmark (stdlib only)

> **Proof, one command:**
> `cd prototype && python3 -m unittest test_uniqueness test_security_adversarial test_option1_fuzz_10k`
> → **10,606 tests pass** (106 hand-written invariant/adversarial +
> 10,500 seeded generated property/fuzz tests).

## Summary

Answer "is this username/email taken?" in milliseconds for 10 billion
accounts, and guarantee two people can never claim the same identity —
even racing at the same instant. The split: **the availability check is
advisory and fast (Bloom filter); the claim is atomic and is the source
of truth (unique constraint).** A Bloom false positive costs one extra
lookup, never a wrong answer; a race is settled by serialising claims
per key on its shard, so exactly one claim wins.

## 1. Requirements and assumptions

- 10B existing accounts; check p99 < 10 ms, dominated by one network hop.
- Concurrent claims of the same normalised identity → exactly one success.
- No holding 10B exact keys in RAM.
- Normalisation is correctness: `Akash`, ` AKASH `, full-width `ＡＫＡＳＨ`
  are one identity.
- Email existence must not leak (enumeration, §6).
- Assumptions: username policy 3–30 chars `[a-z0-9_.-]` after
  normalisation (starts/ends alphanumeric, single separators only);
  emails verified by confirmation link; cross-key ordering irrelevant;
  owner ids come from authenticated upstream auth.

## 2. Back-of-envelope math

| Quantity | Value |
|---|---|
| Accounts | 10,000,000,000 |
| Bloom @ 1% FP | m = −n·ln p/(ln 2)² ≈ 95.9 Gbit ≈ **12 GB**, k ≈ 7 |
| Bloom @ 0.1% FP | ≈ 18 GB, k ≈ 10 |
| Naive exact hash set in RAM | 10B × ~50–100 B/key ≈ **500 GB–1 TB** — rejected |
| Shards (example) | 1,024 → ~9.8M accounts/shard |
| Bloom per shard @ 1% FP | ~12 MB RAM |
| Check, name free | Bloom negative → **zero exact lookups** |
| Check, name taken / FP | 1 exact lookup on 1 shard |

## 3. Design

```
Signup UI ── check ──► API ── normalise ──► ring = consistent_hash(key)
                                                │
                                    Bloom (RAM): absent ┤→ available
                                                 maybe  ┤→ exact lookup
Signup submit ── claim ──► same shard: atomic insert-if-absent
                                    (UNIQUE index) → won / "just taken"
```

- **Normalise first, always:** bounded-length pre-check → NFKC → trim →
  casefold → policy validation. Emails additionally IDNA-encode the
  domain so unicode/punycode forms collide, *including punycode TLDs*
  (`xn--p1ai`), which a naive `tld.isalpha()` check wrongly rejects.
  Dots/plus-tags are not stripped (Gmail-specific; stripping globally
  merges distinct mailboxes elsewhere) — documented, tested.
- **Namespaces:** `u:<username>` / `e:<email>` keys never collide.
- **Reserved names:** exact list plus impersonation variants
  (`a.d.m.i.n`, `adm1n`, `admin-team`, `support123`,
  `m.o.d.e.r.a.t.o.r`, `supp0rt123`, `sign-up`) via a
  separator skeleton against every reserved word plus an
  obfuscated (separator/leet) prefix rule for strong names, so
  legitimate `user-5`, `team-1`, `badminton`, `roverfan` stay
  claimable. Boundary-delimited segments anywhere (`team-admin`),
  role plurals (`admins`), fused compounds with a reserved word or
  qualifier (`adminteam`, `realadmin`, `adminhelp`, `getrover`),
  official-channel variants (`help-team`, `verified123`, `c0ntact`,
  `login123`, `account-team`) and confusable folds (`admmin`,
  `adrnin`, `a6use`, `admln`, `ovvner`, `adnnin`, `aclmin`) are
  blocked. Compounds are also matched as a separator segment or
  with affix digits (`x-adminteam`, `adminteam123`), with ambiguous
  leet readings (`2upportteam`, `he7pdeskteam`, `billin6team`), and
  as multi-word fusions decomposed against the reserved/qualifier
  vocabulary (`adminteamhelp`, `customersupport`, `contactus`);
  length-aware skeleton matching keeps generic collisions (`bing`,
  `modes`, `supportive`) claimable. Repeated-letter runs of any
  length (`aaaadmin`, `suppportlive`), digit-insertion splits
  (`a1dmin`), adjacent-transposition typosquats (`amdin`,
  `supprot`), one-letter deletions of long strong words
  (`supprt`, `offical`), `sysop`/`ithelpdesk`/`noreplies`, role
  plurals (`sysadmins`, `superusers`), `super-` compounds
  (`superadmin`), hub/zone/central/world compounds (`adminhub`)
  and mention/system identities with affixes (`everyone123`)
  are also blocked, as are the sibling official-channel families
  `donotreply`/`mailerdaemon`/`hostmaster`, `signin`/`signout`/
  `logout`, `password`(+reset), `verify`, `moderation`, `auth`,
  `ithelp`, trust-and-safety names, compounds with
  master/head/lead/network/database/forum/group/channel/
  community/platform/product qualifiers (`masteradmin`,
  `networkadmin`), and role z-plurals (`adminz`, `supportz`) --
  while generic name-plus-number forms (`user07`) stay claimable. The accepted cost is that a
  few legitimate compounds (`apiteam`, `myrover`, `rovertech`) are
  also refused.
- **Advisory check vs atomic claim:** both users may see "available";
  the claim re-checks atomically. Correctness never depends on the check.
- **Idempotent claim/confirm:** the same authenticated owner retrying
  after a timeout gets `True` ("I won"), distinct from losing.
- **Reservation with TTL:** hold ~15 min under a token during signup.
  Tokens are stored only as HMACs under a per-store secret,
  compared in constant time,
  minimum length enforced, TTL capped, per-shard reservation count
  capped (flood/Bloom-poisoning bound). A plain claim cannot bypass a
  hold by guessing the owner id — the token must be presented, an
  idempotent confirm retry must re-present the converting token,
  and refreshing a hold cannot extend its total life past the TTL
  cap (no refresh-forever squatting).
- **Deletion cooldown:** releasing a claim tombstones the name
  (default 30 days) so an impersonator cannot instantly re-register
  it; the original owner may reclaim during cooldown.

### Why exactly one claim wins

All claims for a key route to the same shard (deterministic hash of the
normalised key). There, claim is atomic insert-if-absent —
`INSERT ... ON CONFLICT DO NOTHING`, a conditional KV write, or
`SET NX`. The first commits; the rest observe the conflict. No
distributed lock, no 2PC — the unique constraint *is* the lock, scoped
to one key. The prototype models this with a per-shard lock and tests
100 threads racing one name: exactly 1 winner.

### Bloom tier correctness

- No false negatives: claimed ⇒ added to Bloom ⇒ check says "maybe" ⇒
  exact lookup ⇒ taken. Even if Bloom state were lost/rebuilt lagging,
  the atomic claim still rejects duplicates. Defence in depth.
- False positives (~1% of free checks) fall through to exact store:
  one lookup, never a wrong answer, never a lost signup.
- Deletions cannot clear Bloom bits; stale "maybe" costs exact lookups
  until rebuild. Saturation is detectable (`is_saturated`,
  `estimated_fp_rate`) and `rebuild_blooms()` rebuilds from exact +
  live reservations + tombstones, shard by shard.
- Bloom poisoning (filling the filter to raise FP rate) is bounded by
  reservation caps + rate limits (§6) and only ever costs lookups.

## 4. Complexity (DSA)

| Operation | Cost |
|---|---|
| Route to shard | O(log V) ring binary search, V = shards × vnodes |
| Check (free) | O(k) Bloom probes, k ≈ 7, RAM only, 0 exact lookups |
| Check (taken/FP) | O(k) + 1 exact lookup |
| Claim / reserve / confirm | O(k) + 1 atomic insert on 1 shard, O(1) expected |
| Grow shards N → N+1 | ~1/(N+1) of keys move (consistent hashing) |
| Bloom memory | ~1.2 bytes/account @ 1% FP vs 50–100 B exact |

Implementation choices: power-of-two Bloom bit array (mask, not
modulo); double hashing (Kirsch–Mitzenmacher) with odd stride from one
keyed BLAKE2b digest; early-exit Bloom probes; per-shard counters (no
global stats lock on the hot path); compiled reserved-prefix regex and
a length guard so skeleton folding is skipped for long names.

**Keyed hashing:** routing/Bloom hashes accept a shared secret
`routing_key`. Without it, an attacker can precompute usernames that
all land on one shard (hot-shard DoS) or that poison one Bloom filter.
With it, placement is unpredictable to outsiders; all replicas must
share the key, and rotation = rebuild + re-route (planned maintenance).

## 5. Failure modes

| Failure | Behaviour |
|---|---|
| Two claims race | Exactly one wins; loser gets clean "taken" + suggestions. |
| Bloom node/replica down | Route to replica; Bloom is rebuildable from exact store (snapshot + replay). During rebuild, checks fall back to exact lookups: slower, still correct. |
| Crash between exact claim and Bloom add | Check may briefly say "available" (advisory); claim still rejects duplicates; reconciliation re-adds missing keys. |
| Hot shard / botnet on one name | Per-IP/session rate limits + CAPTCHA thresholds; Bloom-negative answers are RAM-cheap; claim contention is per-key. Keyed hashing stops precomputed shard targeting. |
| Growth past 10B | Add shards; consistent hashing moves ~1/N keys; Bloom FP degrades gracefully; exact store unaffected. |
| Reservation squatting/flood | TTL expiry, per-shard caps, per-session caps upstream, confirm requires completing signup. |
| Unicode confusables | NFKC + casefold + restricted username charset (Cyrillic homoglyphs rejected); display-name impersonation is a separate moderation problem. |
| Deleted-name impersonation | Cooldown tombstone blocks other owners. |

## 6. Security and privacy

- **Enumeration:** usernames are public; email existence is never
  confirmed. `public_check()` returns `"generic"` for any well-formed
  email (taken or free) and only reveals format validity; the
  verification email settles registration privately. The internal
  `check_available()` must not be exposed for email.
- **Rate-limit** the check/reserve endpoints per IP/session (Option 3
  machinery), CAPTCHA after thresholds — bulk harvesting and
  reservation floods are the abuse cases. (Upstream of this prototype.)
- **Timing:** `public_check` for email does no store lookup at all, so
  taken/free timing does not differ by existence. Username timing
  (Bloom-negative vs exact) leaks nothing beyond the public answer.
- **Bounded inputs:** length caps before normalisation, bounded
  owner/token/shard/capacity parameters, non-finite TTL/clock
  rejection — adversarial input is rejected cheaply, never crashes.
  Total eager allocation is also bounded (shards × Bloom bits and
  ring points), so individually-valid parameters cannot combine
  into a multi-hundred-GB allocation in one process; total
  reservation and tombstone capacity are bounded the same way.
  Canonical email length is re-checked after IDNA encoding, since
  punycode expansion can push a short unicode domain past 254
  chars, and IDNA rules are checked on the decoded label too (no
  separator hidden in a punycode label, no one-char/digit IDN TLD,
  and the decoded label must re-encode to itself through the
  NFKC/casefold/IDNA pipeline, so punycode cannot preserve a
  character the unicode spelling folds to a different domain).
  Expiry purge is heap-driven, so reserve-at-cap attempts cannot
  force a full-population scan under the shard lock.
  A positive TTL/cooldown too small to move the float clock holds
  for one tick rather than expiring instantly, and a failing clock
  fails a release without mutating the claim or hold.
- **No input echo** in error messages (log injection / PII hygiene);
  reservation tokens hashed at rest, constant-time compared.
- **Owner trust boundary:** `owner` must be an authenticated principal
  id. Idempotent-claim and cooldown-reclaim semantics rely on it;
  exposing claim with a caller-chosen owner would be account takeover
  by design, in any implementation.

## 7. Testing and measured results

10,606 tests, stdlib only, seeded and deterministic:

- 106 hand-written: normalisation collisions/rejections, IDNA +
  punycode-TLD regression, reserved variants vs legitimate names,
  Bloom FP rate + saturation, tiny-Bloom correctness, privacy of
  `public_check`, reservation lifecycle/token rules, cooldown
  tombstones, ring distribution, keyed routing, rebuild, 100-thread
  single-winner and 200-thread distinct-name races, hostile input
  (oversized, control/zero-width, homoglyph, injection shapes,
  non-string types), reservation flood cap, Bloom poisoning,
  concurrent reserve/confirm races.
- 10,500 generated: 2,000 normalisation variants, 3,000 model-based
  random operation sequences vs a reference dict, 2,000 Bloom
  properties, 1,500 email canonicalisation, 1,000 reservation
  lifecycles, 1,000 adversarial-input robustness cases.

Benchmark (`benchmark_uniqueness.py`, single process, this machine;
numbers vary with load): 100,000 claims and 200,000 mixed checks in a
few seconds, with 99,999 of 100,000 free-name checks answered by Bloom
negative (1 false positive → exact lookup, correct answer) and all
taken-name checks confirmed exactly. Honest scope: this proves the
O(k) logic and lookup-avoidance property, not production capacity.

Separately from the test count, `prototype/attack_scenarios.py`
executes 1,511 distinct attack scenarios (families x dimensions:
reserved impersonation, generic-claimable, state machine, numeric
bounds, email canonical/invalid, type confusion, clock failure,
concurrency, replay, capacity, Bloom, privacy, boundaries,
routing, unicode-confusable, email-invisible, expiry-boundary), each checking an invariant; 0 violations at last run.
`TESTING.md` is the full testing matrix (done / not applicable /
not proven per type, with commands and measured results,
including the local SQLite DB-speed harness -- a local model,
not production proof).

Production testing beyond the prototype: race test against the real
unique index under load, Bloom rebuild drill, shard failover,
enumeration rate-limit test, UTS-46 normalisation corpus.

## 8. Honest limits

- Python's `idna` codec is IDNA-2003 (`ß` → `ss`); production should
  use UTS-46 non-transitional processing so `straße.de` and
  `strasse.de` are not merged.
- ASCII-only email local parts (no SMTPUTF8); quoted-string locals
  rejected. A stated policy, not full RFC 5321.
- The prototype is one process: per-shard locks model, but do not
  prove, distributed atomicity — the real UNIQUE constraint does.
- Rate limiting, CAPTCHA, per-account reservation caps and auth are
  upstream responsibilities, specified here but not implemented here.
- No rename/transfer flow; a rename is claim-new + release-old with
  cooldown, and needs product rules for redirects.
- Casefold equivalences merge some non-ASCII forms into ASCII
  (`ß`→`ss`, `ſ`→`s`, full-width→ASCII) in usernames and email
  local parts. That is standard caseless matching, stated here so
  it is a policy decision, not a surprise.
- The prototype's exact store grows with the number of claims in
  RAM (production: rows in the sharded store). Reservations and
  tombstones are count-capped per shard in-process; at the
  tombstone cap the earliest-expiring cooldown is evicted, so a
  flood of claim/release cycles trades the oldest deletion
  protection for bounded memory. Expired reservations/tombstones
  are purged lazily, on rebuild, and via `purge_expired()`.
- Reservation tokens are bearer tokens: minimum length and hashed
  storage are enforced, but entropy is the caller's job (generate
  them with a CSPRNG). Owner ids are compared exactly — the auth
  layer must supply one canonical id per principal.

## 9. MVP order

1. Normalisation + atomic claim on a UNIQUE index (correctness first).
2. Sharding by key hash when one exact store is the bottleneck.
3. Bloom tier per shard when check traffic makes exact lookups costly.
4. Reservations, enumeration rate limits, rebuild tooling.

### Proven patterns
Bloom + exact confirmation (Bloom 1970; RocksDB/LevelDB tiering);
atomic insert-if-absent vs check-then-act races; consistent hashing
(Karger et al. 1997; Dynamo/Cassandra); NFKC + casefold caseless
matching; double hashing (Kirsch–Mitzenmacher 2006).
