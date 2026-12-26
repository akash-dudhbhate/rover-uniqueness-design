# Changelog

All notable changes to this repository are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions are submission milestones, tagged on `main`.

## [Unreleased] — on `dev`

- Attacker round 11 (11 attacker rounds + 1,511 distinct attack
  scenarios in `prototype/attack_scenarios.py`, counted separately
  from tests): invisible characters that IDNA-2003 nameprep maps
  to nothing (variation selectors, Mongolian free variation
  selectors / soft hyphen, combining grapheme joiner) are now
  rejected in email domains, owner ids and tokens -- the unicode
  spelling `exam<VS16>ple.com` silently canonicalised to
  `example.com` while its punycode spelling was rejected;
  `is_reserved_username` now folds homoglyph, combining-mark and
  zero-width spellings (Cyrillic `аdmin`, `admın`, `ádmin`,
  `adm<ZWSP>in`) that the username charset rejects but a raw
  reserved check waved through; crafted ambiguous-leet names
  (`2upportteam` x3) cost ~0.69ms per reserved check (~30x a
  normal name) because each reading variant paid three full fold
  pipelines -- shared base/ligature folds, seen-variant dedup
  and a bitmask word-break DP cut that to ~0.36ms with identical
  answers on a 167,735-name equivalence corpus; Bloom
  `fill_ratio` is O(1) from a maintained set-bit count instead
  of scanning the whole bit array under the filter lock. New
  scenario families: unicode-confusable (48), email-invisible
  (24), expiry-boundary (18). Test suite now 10,606 (106
  hand-written/adversarial + 10,500 generated), all passing
  twice; 1,511 scenarios, 0 invariant violations.

- Adversarial round 6 (10 attacker rounds + 1,421 distinct attack
  scenarios in `prototype/attack_scenarios.py`, counted separately
  from tests): str/bytes subclass lies (`__eq__`/`__len__`) no
  longer bypass owner/token/key bounds; numeric parameters require
  exact int/float types (lying comparisons bypassed TTL/capacity
  bounds); backwards-clock reservation refresh never shortens a
  hold; claim-with-token retry is idempotent after reservation
  expiry; missing official-channel families blocked
  (`donotreply`, `mailerdaemon`, `hostmaster`, `signin`, `logout`,
  `password`, `verify`, `moderation`, `auth`, `ithelp`),
  compound qualifiers (`masteradmin`, `networkadmin`, ...),
  role z-plurals (`adminz`) and trust-and-safety names blocked;
  `is_reserved_username` folds presentation variants
  (`ＡＤＭＩＮ`); generic `user07` no longer overblocked by the
  `userroot` skeleton collision; a failing clock no longer breaks
  settled answers (taken check, idempotent claim). Mutation check
  found and closed an untested wrong-token claim path. Test suite
  now 10,599 (99 hand-written/adversarial + 10,500 generated),
  all passing. `TESTING.md` added with the full testing matrix;
  `prototype/benchmark_db_speed.py` added (local SQLite model,
  not production proof).

- Adversarial round 5: repeated-letter runs of any length
  (`aaaadmin`, `adminnnn`, `suppportlive`) blocked via
  run-collapse matching that keeps `bing`/`supportive`
  claimable; digit-insertion splits (`a1dmin`, `s1upport`),
  adjacent-transposition typosquats (`amdin`, `supprot`,
  signature-gated swap-back) and one-letter deletions of long
  strong words (`supprt`, `offical`; generic `setting`/`billin`/
  `moderater` excluded) blocked; missing `sysop`/`ithelpdesk`/
  `noreplies`, role plurals (`sysadmins`, `superusers`,
  `postmasters`, `webmasters`), `super-` compounds
  (`superadmin`), hub/zone/central/world/officially compounds
  (`adminhub`, `roverworld`) and mention/system identities with
  affixes (`everyone123`, `anonymous-team`) blocked. Generic
  names verified still claimable (`user70`, `setting`, `bing`,
  `modes`, `supportive`, `roverfan`, `x-w`). Test suite now
  10,587 (87 hand-written/adversarial + 10,500 generated), all
  passing.

- Adversarial round 4: fused reserved compounds matched as a
  separator segment or with affix digits (`x-adminteam`,
  `adminteam123`), with ambiguous leet readings (`2upportteam`,
  `he7pdeskteam`, `billin6team`), as multi-word fusions decomposed
  against the reserved/qualifier vocabulary (`adminteamhelp`,
  `customersupport`, `contactus`, `adminsteam`), and with more
  official-channel qualifiers (`techsupport`, `helpline`,
  `adminonline`, `coadmin`, `apiserver`); length-aware skeleton
  matching and -s-only role plurals keep generic names claimable
  (`bing`, `bingteam`, `modes`, `supportive`); email punycode
  labels must re-encode to themselves through the
  NFKC/casefold/IDNA pipeline, closing a duplicate-identity
  bypass for characters IDNA-2003 nameprep preserves but the
  unicode spelling folds (modifier letters, post-3.2 case pairs);
  expiry purge is heap-driven instead of a full-population scan
  under the shard lock on every reserve-at-cap attempt. Test
  suite now 10,582 (82 hand-written/adversarial + 10,500
  generated), all passing.
- Adversarial round 3: reserved-name ligature/l-i confusables
  (`admln`, `ovvner`, `adnnin`, `aclmin`, `he7pdesk`, `2upport`),
  fused official-channel compounds (`adminhelp`, `getrover`,
  `roverapp`) and official-channel variants (`help-team`,
  `verified123`, `c0ntact`, `login123`, `account-team`) blocked;
  email punycode labels may not hide a label separator and IDN
  TLDs must decode to at least two letters; a positive TTL/cooldown
  too small to move the float clock holds for one tick instead of
  expiring instantly; a failing clock no longer deletes a claim or
  reservation before raising; total reservation capacity bounded
  like tombstones; direct-run test guard moved to end of file (it
  previously ran only the first 12 adversarial tests). Test suite
  now 10,576 (76 hand-written/adversarial + 10,500 generated), all
  passing.
- Adversarial round 2: reserved-name segment/plural/compound/
  confusable bypasses (`team-admin`, `admins`, `adminteam`,
  `adrnin`, `a6use`) blocked; huge-int inputs raise `ValueError`
  instead of `OverflowError`; idempotent confirm requires the
  converting token; reservation refresh cannot squat forever;
  tokens stored as per-store-secret HMACs; email labels starting
  with a combining mark rejected in both unicode and punycode
  forms; tombstones capped per shard against claim/release
  cycling. Test suite now 10,570 (70 hand-written/adversarial +
  10,500 generated), all passing.

- Adversarial audit fixes: reserved-name obfuscation bypasses
  (dotted/leet variants such as `m.o.d.e.r.a.t.o.r`, `supp0rt123`,
  `sign-up`), canonical-email length re-checked after IDNA encoding,
  control characters no longer trimmed from input edges, Bloom key/
  item validation, thread-safe Bloom adds, duplicate adds no longer
  inflate the saturation count, total constructor/rebuild allocation
  bounded before allocating, implausible-clock rejection, expired
  reservation release and tombstone purge on rebuild.
- Audit hardening: self-contained prototype in this repo (Bloom filter,
  consistent-hash ring, keyed hashing), privacy-safe email check,
  hashed reservation tokens with caps, idempotent claim, deletion
  cooldown tombstones, punycode-TLD fix, reserved-name impersonation
  variants. Test suite now 10,560 (60 hand-written/adversarial +
  10,500 generated), all passing.

- Professional repository structure: issue/PR templates, CI workflow,
  contributing/security/conduct docs, `docs/` index, branch and
  project-board conventions.

## [1.0.0] — 2026-12-22

### Added
- Option 1 design (`OPTION1-uniqueness.md`) with tested stdlib-only prototype.
- 10,501 tests pass, including 10,000+ generated property/fuzz
  cases (seeded, deterministic), plus benchmark.
