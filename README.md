# Rover Challenge — 10 Billion Accounts — Username/Email Uniqueness

[![Tests](https://github.com/akash-dudhbhate/rover-uniqueness-design/actions/workflows/tests.yml/badge.svg)](https://github.com/akash-dudhbhate/rover-uniqueness-design/actions/workflows/tests.yml)

**The availability check is advisory and fast (Bloom filter); the claim is atomic and is the source of truth (unique constraint).** A Bloom false positive costs one extra lookup, never a wrong answer; a race is settled per key on its shard, so exactly one claim wins.

> **Proof, one command:** `cd prototype && python3 -m unittest test_uniqueness test_security_adversarial test_option1_fuzz_10k`
> → **10,606 tests pass** (106 hand-written invariant/adversarial +
> 10,500 seeded generated property/fuzz cases, stdlib only).
> Benchmark: `python3 benchmark_uniqueness.py` · Attack scenarios:
> `python3 attack_scenarios.py` (1,511 distinct scenarios, counted
> separately from tests) · Testing matrix: [`TESTING.md`](TESTING.md)

By Akash Dudhbhate. This is Option 1 of the Rover system-design
challenge, built completely as supporting work. The main submission
(Option 2 — 1 TB/Day Webhooks) is in
[rover-webhooks-design](https://github.com/akash-dudhbhate/rover-webhooks-design),
which also holds the combined suite and the requested AI chat history:
[`ai-chat-history.html`](https://github.com/akash-dudhbhate/rover-webhooks-design/blob/main/ai-chat-history.html)
(verbatim, 22 Dec 2026) plus
[`AI-HISTORY-SUPPLEMENT.md`](https://github.com/akash-dudhbhate/rover-webhooks-design/blob/main/AI-HISTORY-SUPPLEMENT.md)
(labelled summary through 25 Dec 2026).
One design per repository, not all in one.

## Contents

- `OPTION1-uniqueness.md` — design: requirements, math, architecture, failure
  table, trade-offs, honest limits.
- `prototype/uniqueness.py` — stdlib-only logic prototype.
- `prototype/test_uniqueness.py` — hand-written invariant tests.
- `prototype/test_security_adversarial.py` — hostile-input/abuse tests.
- `prototype/test_option1_fuzz_10k.py` — 10,000+ generated
  property/fuzz tests, seeded and deterministic.
- `prototype/benchmark_uniqueness.py` — benchmark.
- `prototype/benchmark_db_speed.py` — local SQLite DB-speed +
  store-latency harness (local model, not production proof).
- `prototype/attack_scenarios.py` — 1,511 distinct attack
  scenarios (families x dimensions), executed against invariants.
- `TESTING.md` — company-style testing coverage matrix with
  honest done / not-applicable / not-proven status per type.
- `docs/` — documentation index, branching, project board, roadmap.

## Project

- Branches: `main` stable/protected, `dev` integration, short-lived
  `feature/*` / `fix/*` / `docs/*` via PR — [`docs/branching-and-releases.md`](docs/branching-and-releases.md)
- Tracking: GitHub Projects board, labels, milestones, issue and
  comment conventions — [`docs/project-board.md`](docs/project-board.md)
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) ·
  Security: [`SECURITY.md`](SECURITY.md) ·
  Conduct: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) ·
  Changelog: [`CHANGELOG.md`](CHANGELOG.md)

Honest reading: the tests prove the logic is correct and cheap —
not production capacity against real infrastructure. See
[`docs/roadmap.md`](docs/roadmap.md) for what real-infra evidence
would come next.

## License

[MIT](LICENSE) © 2026 Akash Dudhbhate.
