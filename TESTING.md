# Testing — Username/Email Uniqueness Prototype

Company-style testing matrix for `prototype/uniqueness.py`
(stdlib-only logic prototype). Every testing type is listed with
an honest status: **Done**, **Done (local equivalent)**,
**Not proven** (needs production infrastructure), **Not run**
(tool unavailable here), or **N/A** (with reason). Nothing below
claims production capacity: this is one Python process on one
machine (Python 3.12.3 at last run); production correctness rests
on the real UNIQUE constraint / conditional write, and production
latency includes network hops this prototype does not model.

## Headline numbers (last verified run, 26 Dec 2026)

| Evidence | Command (from `prototype/`) | Result |
|---|---|---|
| Unit + adversarial + seeded suite | `python3 -m unittest test_uniqueness test_security_adversarial test_option1_fuzz_10k` | **10,606 tests OK** = 106 hand-written (37 invariant + 69 adversarial) + 10,500 seeded generated |
| Attack scenarios (separate count) | `python3 attack_scenarios.py` | **1,511 distinct scenarios executed, 0 invariant violations** |
| Line coverage (hand tests) | stdlib `sys.settrace` over `uniqueness.py`, 106 hand tests | **96.1%** (888/924 executable lines) |
| Mutation-style checks | 6 hand-made mutants, hand suite per mutant | **6/6 killed** (1 initially survived → regression test added) |
| Benchmark | `python3 benchmark_uniqueness.py` | 100k claims 7.63s (13,113/s); 200k checks 11.38s (17,578/s); 99,999/100,000 free checks Bloom-negative |
| DB-speed harness | `python3 benchmark_db_speed.py` | SQLite local model, see table below — **not** production Redis/Postgres/Kafka proof |

Seeded generated tests are fixed-seed template variations
(`random.Random(10_000+i)` etc. in `test_option1_fuzz_10k.py`:
2,000 normalisation, 3,000 model-based sequences, 2,000 Bloom,
1,500 email, 1,000 reservation, 1,000 adversarial-input). They are
real executed tests with real assertions, but they are **not**
1,000 distinct scenarios and are never counted as such. Known
weakness: several generated categories repeat the same assertion
shape per seed, so the count overstates distinct coverage — that
is exactly what the scenario catalog below complements.

## Attack scenario catalog (1,511 distinct, deduplicated by id)

A scenario = distinct actor/input/state/timing/concurrency/
failure-mode combination + invariant. Families × dimensions:

| Family | Dimensions | Scenarios |
|---|---|---:|
| reserved-impersonation | 30 reserved bases × 12 obfuscations (dotted, segment, digit affix, fused, leet, doubled, split, fullwidth…) | 360 |
| generic-claimable | 32 generic words × 8 affixes (overblocking check) | 256 |
| state-machine | 9 initial states × 15 operations, exact expected outcome | 135 |
| numeric-bounds | 10 parameters × 15 value classes (edges, NaN/inf, bool, Decimal, Fraction, subclass lies…) | 150 |
| email-invalid | 12 bad local shapes × 12 bad domain shapes | 144 |
| clock-failure | 11 clock behaviours × 12 operations, no partial mutation | 132 |
| bloom | 4 capacities × 4 fp-rates × 4 item relations | 64 |
| email-canonical | 6 local shapes × 9 domain spellings | 54 |
| type-confusion | 9 fields × 4 subclass lies (`__eq__`/`__len__`/benign) | 36 |
| concurrency | 20 racing pairs/groups (barrier-synchronised) | 20 |
| boundary-length | 7 fields × length classes around bounds | 16 |
| idempotency-replay | 16 replay/retry sequences | 16 |
| routing | spelling variants × keyed/unkeyed + namespace separation | 13 |
| capacity-dos | caps, heap bounds, constructor products, poisoning | 12 |
| privacy-public-check | 7 kind/state combinations | 7 |
| privacy-error-echo | 6 operations, marker must not appear in errors | 6 |
| unicode-confusable | 6 reserved bases × 8 homoglyph/combining/invisible transforms | 48 |
| email-invisible | 6 invisible IDNA characters × 4 domain positions, unicode + punycode spellings | 24 |
| expiry-boundary | 6 operations × 3 clock offsets around exact expiry | 18 |
| **Total** | | **1,511** |

First harness run found 1 violation that was a harness
expectation error (`max_tombstones=None` is the documented
auto-scale default), corrected in the harness; no code bug.
Real bugs found by the 11 attacker rounds and by mutation
checking are listed in `CHANGELOG.md` with regression tests
in `test_security_adversarial.py` (latest:
`TestAdversarialRound11`).

## Testing types matrix

### Static analysis and supply chain

| Type | Status | Evidence / result |
|---|---|---|
| Compile / syntax | Done | `python3 -m compileall -q prototype` OK |
| Lint (ruff/pyflakes) | Not run | Neither tool installed in this environment; closest equivalent run: AST import audit (all imports stdlib-only) + compileall. No lint result is claimed. |
| Type checking (mypy) | Not run | mypy not installed; annotations are present and runtime type-confusion is tested (exact numeric types, plain-str coercion), but no static type proof is claimed. |
| Code audit | Done | 11 attacker rounds over every public surface; fixes + regression tests per round |
| SAST (bandit/semgrep) | Not run | Tools not installed; equivalent grep audit: no `eval`/`exec`/`pickle`/`subprocess`/`shell=True` in `uniqueness.py` |
| Secrets scan | Done | Grep for hardcoded secret patterns: only labelled test tokens; reservation tokens stored as per-store-secret HMACs, never plaintext (tested) |
| Dependency / supply-chain | Done | Zero third-party dependencies (stdlib only, verified by AST import audit); nothing for pip-audit to audit, no lockfile/SBOM exists |

### Functional

| Type | Status | Evidence / result |
|---|---|---|
| Unit | Done | 106 hand-written tests (normalisation, Bloom, store, adversarial) |
| Component | Done | BloomFilter, normalisers, reserved matcher, store tested in isolation and together |
| Integration | Done (local equivalent) | Reserve → confirm → release → cooldown → reclaim flows in-process; no external service exists to integrate with |
| Contract | Done (local equivalent) | State-machine scenario family pins the exact outcome of 15 operations × 9 states; no external API schema exists |
| System | Not proven | No distributed system here; shard/ring/Bloom are in-process models of the production design |
| E2E | Done (local equivalent) | Full signup-shaped sequences (check → reserve → confirm; claim → release → tombstone → reclaim) executed; real browser/API E2E does not exist |
| Regression | Done | Every fixed bug has a named regression test (rounds 1–6 classes) |
| Smoke | Done | Benchmark + scenario harness run clean in seconds |
| Acceptance | Done (local equivalent) | Design requirements in `OPTION1-uniqueness.md` each mapped to tests/scenarios; no stakeholder UAT (see N/A below) |
| Exploratory | Done | 11 attacker rounds + 1,511-scenario catalog, incl. surfaces with no bug found (recorded as such) |

### Property, fuzz, combinatorial

| Type | Status | Evidence / result |
|---|---|---|
| Property-based | Done | 3,000 model-based sequences vs reference dict; Bloom no-false-negative properties; normalisation fixed-point properties (seeded, deterministic) |
| Fuzz | Done | 1,000 adversarial-input cases + email/username shape matrices; hypothesis not installed, seeded stdlib fuzz is the equivalent used |
| Mutation | Done (mutation-style) | 6 hand-made mutants (reserved check, token compare, Bloom contains, TTL cap, email leak, tombstone owner): 6/6 killed after closing one survivor with a new test. Not a full mutation framework (mutmut not installed). |
| Pairwise / combinatorial | Done | Scenario catalog is explicit families × dimensions (1,511 combos) |
| Boundary / equivalence / negative | Done | Boundary-length family, numeric-bounds family, invalid-shape matrices, negative tests throughout adversarial suite |

### Concurrency, failure, recovery

| Type | Status | Evidence / result |
|---|---|---|
| Concurrency / race | Done | 100-thread one-name exactly-one-winner, 200-thread distinct names, barrier mixed races, 32-thread spike (1 winner) |
| Deadlock | Done | Concurrent purge/stats/rebuild with claims, join timeouts, no deadlock observed |
| Idempotency / replay | Done | Retry/replay family + tests: claim/confirm retries, replay after release/reclaim, double release, token reuse |
| Failure / chaos | Done (local equivalent) | Raising/implausible/backwards/forwards clocks × 12 operations; no partial mutation; settled answers survive broken clock |
| Recovery | Done (local equivalent) | `rebuild_blooms()` from exact + reservations + tombstones after saturation/poisoning; answers preserved |
| Restore / backup | Not proven | No persistence layer exists; rebuild-from-exact-store is the local equivalent, snapshot/restore of a real DB is untested |
| Migration / rollback | N/A | No schema, migrations, or deployed state in the prototype; routing-key rotation = rebuild + re-route (documented, rebuild tested) |

### Performance (single machine, Python, sampled latencies)

| Type | Status | Evidence / result |
|---|---|---|
| Benchmark | Done | See headline + DB-speed tables; sampled p50/p95/p99 include timer overhead, means are the steadier figure |
| Load | Done (local equivalent) | 100k claims + 200k checks; 99,999/100,000 free checks needed zero exact lookups |
| Stress | Done (local equivalent) | Saturated tiny Bloom (cap 16, fp 0.25): 5,000 taken checks all correct, degradation is extra lookups only |
| Spike | Done (local equivalent) | 32-thread barrier burst: exactly 1 same-name winner, 16,001 total claims, 2.69s |
| Soak | Done (short local equivalent) | 5s mixed ops: 98,252 ops (~19,650/s), maxrss flat 47→47 MB. A multi-hour soak is **not proven**. |
| Scalability | Done (local equivalent) | Shard sweep 1/8/64/256, 20k claims each: ~18–25k claims/s, no collapse. 10B-account scalability is **not proven**. |
| Capacity | Done (local equivalent) | Constructor product bounds (Bloom bits, ring points, reservation/tombstone totals) reject multi-GB configs; production capacity **not proven** |

### Database speed (local SQLite model — not production proof)

`benchmark_db_speed.py`, dataset 100,000 rows, 20,000 samples/op
unless noted. SQLite models the claim store's index operations
only; it proves nothing about Redis/Postgres/Kafka, replication,
failover, network hops, or 10B rows.

| Operation | SQLite in-memory p50/p95/p99 | SQLite WAL file p50/p95/p99 |
|---|---|---|
| Point lookup HIT (PK index) | 4.8 / 5.9 / 11.7 µs | 5.6 / 8.5 / 14.9 µs |
| Point lookup MISS | 2.2 / 2.2 / 2.2 µs | 4.6 / 6.9 / 12.3 µs |
| Atomic insert-if-absent (claim) | 3.2 / 6.4 / 12.6 µs | 3.1 / 6.1 / 11.1 µs |
| Insert conflict (claim loser) | 2.2 / 3.5 / 4.6 µs | 2.2 / 4.4 / 4.9 µs |
| Update release → tombstone | 4.2 / 7.4 / 13.7 µs | 4.2 / 6.8 / 13.3 µs |
| Transaction insert+delete (5k) | 9.2 / 14.9 / 21.5 µs | 27.5 / 44.5 / 67.5 µs |
| Delete by PK | 2.9 / 3.3 / 11.1 µs | 3.1 / 19.6 / 50.8 µs |
| Index scan by state, LIMIT 10 (2k) | 6.4 / 6.6 / 14.7 µs | 8.8 / 15.4 / 20.6 µs |

In-process store, same dataset: load 100k claims 9.93s
(~10,075/s); check-taken p50 36.9µs, check-free (Bloom negative)
33.5µs, claim-new 39.2µs, reserve 48.7µs, confirm 49.0µs,
public email check 10.3µs. Python overhead dominates; the design
point is O(k) Bloom probes + at most one exact lookup, not these
absolute numbers.

### Security

| Type | Status | Evidence / result |
|---|---|---|
| Threat model (STRIDE/abuse) | Done | Table below; abuse cases are the adversarial suite + scenario catalog |
| Authn/authz boundaries | Done | `owner` must be an authenticated principal id (documented trust boundary); token possession ≠ owner knowledge; wrong-token/wrong-owner paths tested |
| Injection / encoding | Done | SQL/path shapes, control/zero-width/bidi/tag chars, homoglyphs, IDNA/punycode agreement, fullwidth/ligature folds all tested; errors never echo input |
| DoS / resource exhaustion | Done | Bounded inputs before normalisation, caps on reservations/tombstones/heaps, constructor product bounds, heap-driven purge, Bloom poisoning degrades to lookups only |
| Timing / token / crypto | Done (local equivalent) | HMAC-at-rest tokens, `hmac.compare_digest`, keyed hashing option, email public-check does no lookup. Measured timing side-channel analysis is **not proven**. |
| Audit-log tampering | N/A | Prototype has counters/stats only, no audit log to tamper with; production audit logging is out of scope and untested |
| Replay | Done | See idempotency/replay above |
| Privilege escalation | Done | Owner/token/kind type-confusion, reservation bypass by owner-guess, tombstone reclaim by stranger — all tested |
| Data integrity / reconciliation | Done (local equivalent) | Model-based sequences vs reference dict, `total_claimed` reconciliation, Bloom rebuild from exact store |
| Privacy / PII | Done | Email existence never revealed by `public_check`; no input echo in errors; tokens hashed at rest |
| Dependency / supply-chain | Done | Stdlib only (see static section) |

STRIDE summary: **Spoofing** — reserved/impersonation variants,
token/owner confusion (blocked/tested). **Tampering** — state
only via atomic claim/confirm under per-shard lock; clock
tampering cannot shorten holds or lose claims. **Repudiation** —
no audit log in prototype (N/A above; production must add one).
**Information disclosure** — email enumeration closed by
`public_check`; routing key prevents shard-placement inference.
**Denial of service** — bounded everything, caps, keyed hashing
against hot-shard precomputation; rate limiting is upstream.
**Elevation of privilege** — reservation/token/owner boundaries
above; caller-chosen owner ids would be takeover by design in
any implementation, hence the documented auth boundary.

### Compatibility, observability, CI

| Type | Status | Evidence / result |
|---|---|---|
| Compatibility | Done (local) / Not run (other versions) | Run on Python 3.12.3 here; CI matrix defines 3.11/3.12/3.13, other versions not run in this environment |
| Observability / metrics | Done (local equivalent) | Per-shard counters, `stats()`, `saturated_shards()`, `total_claimed`; no logging framework in prototype |
| Logging | N/A | Library prototype emits no logs; error-message hygiene (no input echo) is tested instead |
| CI reproducibility | Done (defined) / Not proven (remote run) | `.github/workflows/tests.yml`: stdlib only, no installs, 3-version matrix; remote CI result not observed from here |

### Not applicable (no UI exists)

| Type | Status | Reason |
|---|---|---|
| UI / browser | N/A | No UI, no web surface; library + CLI benchmarks only |
| Accessibility | N/A | No user interface to make accessible |
| Localization | N/A | No user-facing strings; username/email normalisation is Unicode-aware and tested, which is a different property |
| UAT | N/A | No end users or acceptance environment for a design prototype |

## Remaining known negatives / trade-offs

- Reserved-name matching is heuristic: some impersonation shapes
  remain claimable by design or as accepted negatives (e.g.
  generic function words like `sales`/`careers`, `customercare`,
  transpositions of 4-letter words like `hepl`, one-substitution
  typosquats like `sypport`, compounds with unlisted qualifiers).
  Conversely some legitimate compounds are refused (`myrover`,
  `rovertech`, `producthelp`-shaped names). Never claim bug-free.
- Python's IDNA-2003 codec merges `straße`/`strasse`; production
  needs UTS-46 non-transitional processing.
- Exact store grows with claims in RAM in the prototype;
  reservations/tombstones are capped, claims are the database's
  job in production.
- Import builds ~29k compound-skeleton entries (~0.7s, ~43MB
  process RSS at last measure) — the cost of the reserved-name
  tables; a production service would precompute/share them.
- Timing side channels, distributed atomicity, failover, and
  10B-scale capacity are design arguments, not measured proof.
