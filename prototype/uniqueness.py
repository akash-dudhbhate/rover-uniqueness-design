"""Username/email uniqueness for 10B accounts — logic prototype (stdlib only).

Design split (see ../OPTION1-uniqueness.md):
  * Availability check is ADVISORY and fast: per-shard Bloom filter.
    "Absent" => definitely free, zero exact-store lookups.
    "Maybe"  => confirm in the exact store, so a Bloom false positive
    costs one lookup, never a wrong answer.
  * Claim is ATOMIC and is the source of truth (production: UNIQUE index /
    INSERT ... ON CONFLICT DO NOTHING / conditional write). Claims for a
    key serialise on its shard, so exactly one concurrent claim wins.
  * Normalisation happens before routing/storage, so case, surrounding
    space and full-width variants are one identity, not three accounts.

Hardening in this version (audit-driven):
  * Self-contained Bloom filter (no cross-option import), power-of-two
    bit array (mask, not modulo), double hashing with odd stride,
    saturation detection and rebuild-from-exact-store.
  * Consistent-hash ring with virtual nodes (adding a shard moves
    ~1/N of keys) instead of modulo routing (which remaps ~everything).
    Optional keyed hashing (routing_key) so attackers cannot precompute
    keys that all land on one shard (hot-shard / Bloom-poisoning DoS);
    all replicas must share the same key.
  * Bounded everything: shard count, Bloom capacity, owner/token size,
    reservation count per shard and TTL cap — adversarial input is
    rejected cheaply, before expensive normalisation where possible.
  * Reservation tokens are stored only as HMACs under a per-store
    secret and compared in constant time; a plain claim can no longer
    bypass a reservation by guessing that token == owner, an
    idempotent confirm must re-present the converting token, and
    refreshing a reservation cannot extend the total hold past the
    TTL cap (no refresh-forever squatting).
  * Reserved-name matching covers boundary-delimited segments
    anywhere (team-admin), role plurals (admins), fused compounds
    (adminteam, realadmin, adminhelp, getrover), official-channel
    variants (contact-team, c0ntact, login123) and confusable
    folds (adrnin, admmin, a6use, admln, ovvner), not only prefixes.
    Compounds are also matched as a separator segment or with
    leading/trailing digits (x-adminteam, adminteam123), with
    ambiguous leet readings (2upportteam, he7pdeskteam,
    billin6team), and as multi-word fusions decomposed against
    the reserved/qualifier vocabulary (adminteamhelp,
    customersupport, contactus). Repeated-letter runs of any
    length (aaaadmin, suppportlive), digit-insertion splits
    (a1dmin, s1upport), adjacent-transposition typosquats
    (amdin, supprot, amdinteam) and one-letter deletions of
    long strong words (supprt, offical) are also blocked, as
    are sysop/ithelpdesk/noreplies, the role plurals sysadmins/
    superusers/postmasters/webmasters, super- compounds
    (superadmin), hub/zone/central/world compounds (adminhub,
    roverworld) and mention/system identities with affixes
    (everyone123, anonymous-team) -- while generic names that
    merely collide with a collapsed skeleton (bing, modes,
    supportive) or contain a reserved substring (badminton,
    roverfan) stay claimable.
  * Tombstones and reservations are capped per shard and in total
    (earliest-expiring cooldown evicted first) so claim/release
    cycling and reservation floods cannot grow memory without
    bound, and expiry purge is heap-driven (cost proportional to
    expired entries, not a full scan under the shard lock on
    every reserve-at-cap attempt); numeric inputs are
    range-checked before any float conversion, so huge ints
    raise ValueError, not OverflowError, and a positive
    TTL/cooldown too small to move the float clock still holds
    for one tick instead of expiring instantly.
  * Email IDNA validation applies to the decoded label too: a
    punycode label may not hide a label separator, an IDN TLD
    must decode to at least two letters (no one-char/digit TLDs
    smuggled past the ASCII checks), and the decoded label must
    re-encode to itself through the same NFKC/casefold/IDNA
    pipeline as the unicode spelling, so a punycode label cannot
    preserve a character (modifier letters, post-IDNA-2003 case
    pairs) that the unicode spelling folds to a different domain.
  * Idempotent claim/confirm for the same authenticated owner, so a
    retry after a timeout can tell "I won" from "someone else won".
  * Release-with-cooldown tombstones, so a deleted name cannot be
    instantly re-registered by an impersonator.
  * Privacy-safe public check: email existence is never revealed.
  * Error messages never echo raw input (log-injection / PII hygiene).
  * Per-shard counters (no global stats lock on the hot path).
  * Round-11 attacker hardening: invisible characters that
    IDNA-2003 nameprep maps to nothing (variation selectors,
    Mongolian free variation selectors / soft hyphen, combining
    grapheme joiner) are rejected in email domains, owner ids and
    tokens instead of silently canonicalising ``exam<VS>ple.com``
    to ``example.com`` while the punycode spelling of the same
    label was rejected; ``is_reserved_username`` also folds
    homoglyph / combining-mark / zero-width spellings
    (Cyrillic ``аdmin``, ``admın``, ``ádmin``, ``adm<ZWSP>in``)
    that the username charset rejects but a raw reserved check
    used to wave through; crafted ambiguous-leet names no longer
    pay three full fold pipelines per reading variant, and
    Bloom ``fill_ratio`` is O(1) instead of a full bit-array scan
    under the filter lock.
  * Round-6 attacker hardening: str/bytes subclasses are coerced
    to plain values with real lengths (lying __eq__/__len__
    bypassed owner/token/key bounds), numeric parameters require
    exact int/float types (lying comparisons bypassed TTL and
    capacity bounds), a backwards-clock refresh never shortens a
    reservation, a winning claim records any presented token so
    its identical retry is idempotent, missing official-channel
    families (donotreply, mailerdaemon, signin, password, verify,
    moderation, auth) and compound qualifiers (masteradmin,
    networkadmin) plus role z-plurals (adminz) are blocked while
    generic name-plus-number forms (user07) stay claimable, and
    settled answers (taken check, idempotent claim) do not need a
    working clock.

Honest scope: this models the logic and its invariants in one process.
Production correctness rests on the real unique constraint; capacity
claims need real-infra load tests (see ../docs/roadmap.md).
"""

from __future__ import annotations

import bisect
import hashlib
import heapq
import hmac
import itertools
import math
import re
import secrets
import threading
import time
import unicodedata

__all__ = [
    "BloomFilter",
    "ShardedUniquenessStore",
    "canonical_key",
    "normalize_email",
    "normalize_username",
    "is_reserved_username",
]

def _plain_str(value: str) -> str:
    """Plain-str copy of a str (subclass) value.

    A str subclass can lie through __len__/__eq__/__hash__: an
    owner whose __eq__ always returns True made every later claim
    look idempotent and let a stranger release the claim, and a
    token whose __len__ lied bypassed the minimum-length rule.
    Slicing via str.__getitem__ yields the real content as an
    exact str; lengths are likewise read with str.__len__.
    """
    return value if type(value) is str else str.__getitem__(
        value, slice(None))


# --------------------------------------------------------------------------
# Normalisation policy
# --------------------------------------------------------------------------

# 3-30 chars, starts/ends alphanumeric, single separators only inside.
# (Trailing dots/dashes and "a..b" / "a.-b" are impersonation/confusion
# bait and are rejected, unlike a looser [a-z0-9_.-]{2,29} policy.)
_USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9]|[._-](?=[a-z0-9])){1,28}[a-z0-9]$")
_MAX_USERNAME_RAW = 64          # reject before NFKC (CPU/memory DoS guard)
_MAX_EMAIL_RAW = 320            # allows surrounding space; canonical <= 254
_EMAIL_LOCAL_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-/=?^_`{|}~."
)
# Invisible characters IDNA-2003 nameprep maps to nothing (or
# preserves as a distinct invisible label character): variation
# selectors, Mongolian free variation selectors and soft hyphen,
# combining grapheme joiner. The unicode spelling
# "exam<VS16>ple.com" canonicalised silently to "example.com"
# while the punycode spelling of that label was rejected -- the
# two spellings disagreed, and an invisible character could be
# smuggled into a displayed email / owner id / token. Zero-width
# and bidi format characters (category Cf) were already rejected;
# these are Mn/Pd, so they slipped past that check.
_INVISIBLE_CHARS = frozenset(
    chr(cp) for cp in (
        [0x034F, 0x1806, 0x180B, 0x180C, 0x180D, 0x180F]
        + list(range(0xFE00, 0xFE10))
        + list(range(0xE0100, 0xE01F0))))
# Latin lookalikes from Cyrillic / Greek / Armenian / IPA /
# small-capitals, folded only for the reserved-name check: the
# username charset already rejects these spellings, but a raw
# is_reserved_username("аdmin") used to answer False for a name
# that visually is "admin". Best-effort confusable fold, not a
# full UTS-39 skeleton; ambiguous glyphs take their visual
# reading (sigma -> o, eta -> n, mu -> u).
_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ԝ": "w", "м": "m", "к": "k", "н": "h", "т": "t", "в": "b",
    "г": "r", "є": "e", "ӏ": "l", "ө": "o", "ү": "y",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "β": "b",
    "η": "n", "μ": "u", "π": "n", "σ": "o", "ϲ": "c", "ϳ": "j",
    "γ": "y",
    # Armenian
    "ա": "a", "ե": "e", "հ": "h", "մ": "m", "ն": "n", "պ": "p",
    "վ": "v", "յ": "y", "կ": "k", "գ": "g", "զ": "z", "լ": "l",
    "ր": "r", "ֆ": "f", "օ": "o", "ս": "u", "տ": "t", "ո": "n",
    # Latin-extended / IPA / small capitals
    "ɑ": "a", "ı": "i", "ƒ": "f", "ɡ": "g", "ə": "e", "ɘ": "e",
    "ɗ": "d", "ħ": "h", "ł": "l", "ŋ": "n", "ø": "o", "þ": "p",
    "ŧ": "t", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ʜ": "h",
    "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n",
    "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v",
    "ᴡ": "w", "ʏ": "y", "ᴢ": "z", "ᴀ": "a", "ɔ": "o", "ʋ": "v",
    "ʌ": "v", "ɟ": "j", "ʂ": "s",
})

RESERVED = frozenset({
    "admin", "administrator", "root", "support", "help", "helpdesk",
    "system", "rover", "api", "www", "official", "verified", "staff",
    "moderator", "mod", "security", "abuse", "postmaster", "webmaster",
    "noreply", "no-reply", "billing", "legal", "privacy", "info",
    "contact", "team", "owner", "superuser", "sysadmin", "operator",
    "service", "account", "accounts", "login", "signup", "register",
    "settings", "profile", "user", "users", "null", "undefined",
    "anonymous", "guest", "everyone", "here", "sysop", "ithelpdesk",
    "noreplies", "donotreply", "mailerdaemon", "hostmaster",
    "signin", "signout", "logout", "password", "verify",
    "verification", "moderation", "auth", "safety", "trustsafety",
    "trustandsafety",
})
_LEET = str.maketrans({"0": "o", "1": "i", "2": "z", "3": "e", "4": "a",
                       "5": "s", "6": "b", "7": "t", "8": "b", "9": "g"})
# Precompiled/translate forms: reserved matching runs on every
# username check/claim, and the transposition swap-back multiplies
# the fold calls, so per-call re.sub compilation is measurable.
_SEP_DELETE = str.maketrans("", "", "._-")
_RUN_RE = re.compile(r"(.)\1+")


def _skeleton(username: str, ligatures: bool = True) -> str:
    """Confusable-folded form used only for reserved-name matching.

    Separators and leet digits fold away, ligature lookalikes fold
    (``rn``/``nn`` -> ``m`` as in ``adrnin``/``adnnin``, ``vv`` ->
    ``w`` as in ``ovvner``, ``cl`` -> ``d`` as in ``aclmin``),
    ``l`` folds to ``i`` (``admln``, ``offlcial``, ``apl`` -- the
    two glyphs are identical in many sans fonts), and doubled
    letters collapse (``admmin``, ``suppport``) -- applied to both
    the candidate and the reserved words, so ``support``/``suport``
    share a skeleton by design. The ligature folds conflict with
    doubled-letter collapse (``adminn`` must collapse to ``admin``,
    not fold to ``admim``), so matching checks both the ligature
    and plain skeletons of candidate and reserved words.
    """
    folded = username.translate(_SEP_DELETE).translate(_LEET)
    if ligatures:
        folded = folded.replace("rn", "m").replace("nn", "m") \
            .replace("vv", "w").replace("cl", "d")
    folded = folded.replace("l", "i")
    return _RUN_RE.sub(r"\1", folded)


def _base_form(word: str) -> str:
    """Separators deleted, leet digits folded: the shared input
    to the skeleton, word-break and run-collapse checks. A
    crafted ambiguous-leet name (``2upportteam`` x3) used to pay
    this fold -- plus the ligature chain -- three times per
    reading variant, ~30x the cost of a normal name on the
    unauthenticated availability-check path."""
    return word.translate(_SEP_DELETE).translate(_LEET)


def _ligature_fold(base: str) -> str:
    if not any(lig in base for lig in ("rn", "nn", "vv", "cl")):
        return base
    return base.replace("rn", "m").replace("nn", "m") \
        .replace("vv", "w").replace("cl", "d")


def _skeletons(word: str) -> frozenset:
    base = _base_form(word)
    return _skeletons_from_base(base, _ligature_fold(base))


def _skeletons_from_base(base: str, ligature: str) -> frozenset:
    plain = _RUN_RE.sub(r"\1", base.replace("l", "i"))
    if ligature == base:
        return frozenset({plain})
    return frozenset({plain, _RUN_RE.sub(r"\1",
                                    ligature.replace("l", "i"))})


# Only strong impersonation names get skeleton/prefix matching
# (a.d.m.i.n, adm1n, admin-team, support123). That includes the
# official-channel words (help, verified, contact, privacy, info,
# legal, account, login, signup, settings, profile, service,
# operator): contact-team / c0ntact / login123 impersonate an
# official channel just as support-team does, so exact-match-only
# was a bypass. Mention/system identities (everyone, here,
# anonymous, null, undefined) are strong for the same reason:
# everyone123 / anonymous-team impersonate a system identity.
# Generic identity words (user, users, team, guest) stay
# exact-match only, so legitimate names like user-5 (leet
# skeleton "users"), user-123, team-1 and guest-1 remain
# claimable. sysop / ithelpdesk / noreplies are role and
# official-channel names that were missing from the list
# (likewise donotreply/mailerdaemon/hostmaster beside
# noreply/postmaster, signin/signout/logout beside login,
# password/verify/moderation/auth official-channel identities)
# entirely (superuser was reserved, sysop was claimable).
_PREFIX_RESERVED = frozenset({
    "admin", "administrator", "root", "support", "help", "helpdesk",
    "system", "rover", "official", "verified", "staff", "moderator",
    "security", "abuse", "billing", "sysadmin", "superuser",
    "postmaster", "webmaster", "noreply", "api", "www", "mod",
    "owner", "legal", "privacy", "info", "contact", "operator",
    "service", "account", "accounts", "login", "signup", "register",
    "settings", "profile", "everyone", "here", "anonymous", "null",
    "undefined", "sysop", "ithelpdesk", "noreplies", "donotreply",
    "mailerdaemon", "hostmaster", "signin", "signout", "logout",
    "password", "verify", "verification", "moderation", "auth",
    "safety", "trustsafety", "trustandsafety",
})
def _skeleton_lengths(sources) -> dict:
    """Skeleton -> source-word lengths that produce it.

    Matching is length-aware (within two chars, one for short
    sources): doubled-letter collapse plus the l->i fold makes
    ``billing`` and the generic name ``bing`` share a skeleton,
    and ``billingteam``/``bingteam`` likewise, but they differ by
    three chars, while genuine confusable variants (``admmin``,
    ``suport``, ``adrnin``, ``aadminn``) differ by at most two.
    A plain skeleton set overblocked ``bing`` (and a lone ``w``
    segment, via ``www`` collapsing to ``w``); the length check
    keeps the variants blocked and the generic names claimable.
    """
    out: dict[str, set] = {}
    for src in sources:
        src_len = len(src.translate(_SEP_DELETE))
        for skel in _skeletons(src):
            out.setdefault(skel, set()).add(src_len)
    return {skel: frozenset(lengths) for skel, lengths in out.items()}


def _skeleton_match(word: str, *lengths_by_skeleton: dict) -> bool:
    base = _base_form(word)
    return _skeleton_match_forms(
        _skeletons_from_base(base, _ligature_fold(base)),
        len(base), any(ch.isdigit() for ch in word),
        lengths_by_skeleton)


def _skeleton_match_forms(skeletons, cand_len: int, has_digit: bool,
                          lengths_by_skeleton) -> bool:
    # A candidate still carrying digits is mostly a name plus a
    # number (user07), not a leet spelling two letters short of a
    # compound (userroot -> skeleton "userot", which user07 also
    # folds to): digit candidates may be at most one char shorter
    # than the source. Genuine leet spellings are full-length
    # (adm1nteam, supp0rt) or one deletion short (supp0rt).
    for skel in skeletons:
        for lengths in lengths_by_skeleton:
            src_lengths = lengths.get(skel)
            if src_lengths is None:
                continue
            for src_len in src_lengths:
                if abs(cand_len - src_len) <= (1 if src_len <= 4
                                               else 2) \
                        and not (has_digit
                                 and src_len - cand_len > 1):
                    return True
    return False


_RESERVED_SKELETON_LENGTHS = _skeleton_lengths(_PREFIX_RESERVED)

# Obfuscated strong-prefix pattern: separators may sit between any
# letters and common leet digits may stand in for letters, but a
# boundary (end, separator or digit) must follow the reserved word.
# This catches a.d.m.i.n-team, adm1n-team, supp0rt123 and dotted
# long names (m.o.d.e.r.a.t.o.r) that a plain skeleton/prefix check
# misses, while roverfan / supportive / administratorx (letter
# boundary) stay claimable.
# i/l are interchangeable glyphs (admln, heipdesk, apl); 7 stands
# for both t and l (he7pdesk), 2 for s as well as z (2upport).
# m/d/w also match their ligature lookalikes (adnnin, aclmin,
# ovvner, vvww), mirroring the skeleton folds so the digit- and
# separator-boundary forms are caught too, not only the exact form.
_LEET_ALTERNATIVES = {"a": "[a4]", "b": "[b68]", "d": "(?:d|cl)",
                      "e": "[e3]", "g": "[g69]", "i": "[i1l]",
                      "l": "[l1i7]", "m": "(?:m|rn|nn)",
                      "o": "[o0]", "s": "[s52]", "t": "[t7]",
                      "w": "(?:w|vv)", "z": "[z2]"}


def _obfuscated(word: str) -> str:
    return r"[._-]?".join(_LEET_ALTERNATIVES.get(ch, ch) for ch in word)


_PREFIX_RESERVED_RE = re.compile(
    "^(?:"
    + "|".join(_obfuscated(w) for w in sorted(
        _PREFIX_RESERVED, key=len, reverse=True))
    + r")(?:$|[._-]|\d)")

# A strong reserved word as a boundary-delimited segment ANYWHERE
# (team-admin, x.support, 1admin, x-a-d-m-i-n), not only as a prefix:
# anchoring at the start let team-support / real-admin straight past.
# Letter boundaries on both sides still allow badminton / roverfan.
_SEGMENT_RESERVED_RE = re.compile(
    r"(?:^|[._-]|\d)(?:"
    + "|".join(_obfuscated(w) for w in sorted(
        _PREFIX_RESERVED, key=len, reverse=True))
    + r")(?:$|[._-]|\d)")

# Plurals of role names (admins, moderators, officials, sysadmins,
# superusers, postmasters, webmasters, sysops) impersonate
# just as well as the singular. Generic plurals (roots, apis) and
# verbs stay claimable, so this is a role-only list. Only the -s
# and slang -z plurals (adminz, supportz): none of these words
# takes -es, and mod+es is the generic English word "modes",
# which must stay claimable.
_ROLE_RESERVED = frozenset({
    "admin", "administrator", "moderator", "mod", "owner",
    "official", "rover", "support", "staff", "sysadmin",
    "superuser", "postmaster", "webmaster", "sysop", "ithelpdesk",
})
_PLURAL_RESERVED_RE = re.compile(
    r"(?:^|[._-]|\d)(?:"
    + "|".join(_obfuscated(w) for w in sorted(
        _ROLE_RESERVED, key=len, reverse=True))
    + r")[sz](?:$|[._-]|\d)")
_ROLE_SKELETON_LENGTHS = _skeleton_lengths(
    w + suffix for w in _ROLE_RESERVED for suffix in ("s", "z"))

# Concatenated compounds with no separator at all: adminteam,
# teamrover, supportaccount, realadmin, adminverified. A strong word
# fused with any reserved word or an impersonation qualifier is
# blocked; roverfan / supportive (non-reserved suffix) stay allowed.
# Qualifiers include the fused official-channel compounds that
# need no separator to impersonate: adminhelp, rovercare, adminhq,
# roverapp, getrover, myadmin, askadmin, joinrover, helloadmin,
# admincenter, rovernews, customersupport, techsupport,
# contactus, helpline, adminonline, supportchat, roverbot,
# officialpage, adminmail, coadmin, apiserver, rovercom,
# superadmin (superuser was reserved, superadmin was claimable),
# adminhub, adminzone, supportcentral, roverworld and
# adminofficially. The
# accepted cost is that a few legitimate compounds (myrover,
# roverapp, rovertech) are also refused; qualifiers alone or with
# a generic word (techteam, website, emailus, callus) stay allowed
# because a compound must contain a strong word.
_QUALIFIERS = frozenset({"real", "the", "verified", "true", "iam", "im",
                         "its", "official", "help", "care", "hq", "app",
                         "get", "ask", "join", "my", "hello", "center",
                         "centre", "desk", "news", "updates", "alerts",
                         "global", "pro", "customer", "tech", "online",
                         "live", "chat", "bot", "ai", "line", "mail",
                         "email", "page", "site", "web", "portal",
                         "server", "panel", "console", "dashboard",
                         "us", "co", "com", "net", "org", "io", "need",
                         "call", "reach", "talk", "super", "hub",
                         "zone", "central", "world", "officially",
                         "reset", "forgot", "it", "master", "head",
                         "lead", "chief", "senior", "junior", "sub",
                         "mini", "temp", "network", "database",
                         "forum", "group", "channel", "community",
                         "platform", "product"})
# Qualifiers whose skeleton collides with a generic suffix are
# word-break vocabulary only, not compound-skeleton sources:
# support+live skeletonises to "suportive", the skeleton of the
# generic word "supportive" (l->i plus doubled-letter collapse),
# and line/mail/online/call/panel/portal/console/email have the
# same l-i collision shape. The exact fused forms (supportlive,
# helpline, adminonline) are still blocked by decomposition,
# which preserves letter counts; only doubled-letter variants
# of those compounds (suppportlive) slip through.
_QUALIFIERS_SKELETON = _QUALIFIERS - {
    "live", "line", "mail", "email", "online", "call", "panel",
    "portal", "console"}
# "www" is excluded from compound skeletons: it collapses to "w",
# so www+co / www+get skeletonise to the generic names "wco" /
# "wget". Exact www compounds (wwwteam, adminwww) are still
# blocked by word-break decomposition, which preserves counts.
_COMPOUND_STRONG = _PREFIX_RESERVED - {"www"}
_COMPOUND_SOURCES = {
    a + b
    for strong in _COMPOUND_STRONG
    for other in (RESERVED | _QUALIFIERS_SKELETON
                  | _PREFIX_RESERVED) - {"www"}
    for a, b in ((strong, other), (other, strong))
    if a != b}
_COMPOUND_SOURCES |= {c + "s" for c in _COMPOUND_SOURCES}
# Pluralised role word fused with another word (adminsteam,
# supportsteam): the plural regex needs a boundary after the -s,
# so the fused form needs its own compound sources.
_COMPOUND_SOURCES |= {
    a + b
    for role in _ROLE_RESERVED
    for other in (RESERVED | _QUALIFIERS_SKELETON
                  | _PREFIX_RESERVED) - {"www"}
    for suffix in ("s", "z")
    for a, b in ((role + suffix, other), (other, role + suffix))
    if role != other}
_COMPOUND_SKELETON_LENGTHS = _skeleton_lengths(_COMPOUND_SOURCES)


def _run_collapsed(word: str) -> set:
    """Leet/ligature fold with letter runs collapsed, no l->i fold.

    Skeleton matching is length-aware (within two chars) so the
    generic ``bing`` does not collide with ``billing``, but that
    tolerance let three-or-more repeated letters through:
    ``aaaadmin``, ``adminnnn``, ``roooover`` and ``wwwww`` were
    claimable. Run-collapse without the l->i fold distinguishes
    them (``billing`` -> ``biling``, ``bing`` -> ``bing``;
    ``supportlive`` -> ``suportlive``, ``supportive`` ->
    ``suportive``), so any amount of letter repetition in a
    reserved word or compound matches, however long the run.
    """
    base = _base_form(word)
    return _run_collapsed_from_base(base, _ligature_fold(base))


def _run_collapsed_from_base(base: str, ligature: str) -> set:
    # Both forms, as with skeletons: the ligature fold turns a
    # trailing n-run into m (adminnnn -> admimn), so the plain
    # form must be checked too, and vice versa (adrnrnin).
    return {_RUN_RE.sub(r"\1", base),
            _RUN_RE.sub(r"\1", ligature)}


# Run-collapsed reserved/compound sources. Unlike the skeleton
# sources this uses every qualifier (live/line/mail/... included):
# run-collapse keeps ``supportive`` and ``supportlive`` distinct,
# so the doubled-letter variant ``suppportlive`` is caught too.
# ``www`` compounds stay excluded (``wget``/``wco`` are generic);
# the bare ``www`` run form (``w``) is included via the prefix set,
# with a length guard at the check site so a lone ``w`` segment
# (x-w, or split out by a digit run) stays claimable.
_ALL_COMPOUNDS = set()
_RUN_COLLAPSED_LENGTHS: dict[str, set] = {}


def _add_run_collapsed(word: str) -> None:
    src_len = len(word.translate(_SEP_DELETE))
    for form in _run_collapsed(word):
        _RUN_COLLAPSED_LENGTHS.setdefault(form, set()).add(src_len)


def _run_collapsed_match(word: str) -> bool:
    base = _base_form(word)
    return _run_collapsed_match_forms(
        _run_collapsed_from_base(base, _ligature_fold(base)),
        len(base), any(ch.isdigit() for ch in word))


def _run_collapsed_match_forms(forms, cand_len: int,
                               has_digit: bool) -> bool:
    # Same digit guard as _skeleton_match: user07 run-collapses
    # to the userroot compound form, but a name-plus-number two
    # chars short of the compound is not that compound. Letter
    # runs of any length still match (aaaadmin).
    for form in forms:
        src_lengths = _RUN_COLLAPSED_LENGTHS.get(form)
        if src_lengths is None:
            continue
        for src_len in src_lengths:
            if not (has_digit and src_len - cand_len > 1):
                return True
    return False


for _w in _PREFIX_RESERVED:
    _add_run_collapsed(_w)
for _w in _ROLE_RESERVED:
    _add_run_collapsed(_w + "s")
    _add_run_collapsed(_w + "z")
for _strong in _COMPOUND_STRONG:
    for _other in (RESERVED | _QUALIFIERS | _PREFIX_RESERVED) - {"www"}:
        if _strong == _other:
            continue
        for _compound in (_strong + _other, _other + _strong):
            _ALL_COMPOUNDS.add(_compound)
            _ALL_COMPOUNDS.add(_compound + "s")
            _add_run_collapsed(_compound)
            _add_run_collapsed(_compound + "s")
for _role in _ROLE_RESERVED:
    for _other in (RESERVED | _QUALIFIERS | _PREFIX_RESERVED) - {"www"}:
        if _role == _other:
            continue
        for _suffix in ("s", "z"):
            _ALL_COMPOUNDS.add(_role + _suffix + _other)
            _ALL_COMPOUNDS.add(_other + _role + _suffix)
            _add_run_collapsed(_role + _suffix + _other)
            _add_run_collapsed(_other + _role + _suffix)

# Sorted-letter signatures of every reserved/compound source: an
# adjacent transposition preserves the letter multiset, so the
# swap-back check in is_reserved_username only runs for
# candidates that could actually be a transposed source (generic
# names skip it entirely -- it is the expensive check).
# Transposition combined with leet/doubling or inside a
# three-word fusion does not preserve a source signature and is
# an accepted negative.
_TRANSPOSITION_SIGNATURES = {
    "".join(sorted(w))
    for w in _PREFIX_RESERVED | _ALL_COMPOUNDS
    | {w + suffix for w in _ROLE_RESERVED
       for suffix in ("s", "z")}}

# One-letter-deletion typosquats of long strong words (supprt,
# offical, verifed, securty, accout): skeleton matching only
# catches deletions of a doubled or l/i letter. Short words are
# excluded (rove/over/admi are generic), as are the deletion
# variants that are generic words/names themselves (setting,
# billin, moderater). Exact-candidate only: a deletion inside a
# fused compound (supprtteam) is an accepted negative.
_DELETION_VARIANTS = frozenset(
    {w[:i] + w[i + 1:]
     for w in _PREFIX_RESERVED if len(w) >= 7
     for i in range(len(w))}
    - {"setting", "billin", "moderater"} - RESERVED - _QUALIFIERS)


def _fold(word: str) -> str:
    """Leet/ligature/l-i fold WITHOUT doubled-letter collapse.

    Used for word-break decomposition, where letter counts must
    be preserved (``billing`` folds to ``biiiing``, so ``bingteam``
    does not decompose as billing+team).
    """
    return _ligature_fold(_base_form(word)).replace("l", "i")


# Vocabulary for multi-word fusion decomposition (adminteamhelp,
# realadminteam, theofficialrover, customersupport): a candidate
# that decomposes entirely into reserved/qualifier words, at
# least one of them strong, is an impersonation compound however
# many words are fused. Generating triple-compound skeletons
# instead would need ~10^6 entries. Legitimate names do not
# decompose (badminton, roverfan -- "fan" is not vocabulary --
# supportive, accountant, information, helpful, contactme,
# privacypolicy), and decompositions with no strong word
# (teamwork, careteam, website, emailus) stay claimable.
_WORD_PARTS: dict[str, bool] = {}
for _w in RESERVED | _QUALIFIERS | _PREFIX_RESERVED:
    _WORD_PARTS[_fold(_w)] = _WORD_PARTS.get(_fold(_w), False) \
        or _w in _PREFIX_RESERVED
for _w in _PREFIX_RESERVED:  # strong plurals as parts: adminsteam
    _WORD_PARTS[_fold(_w + "s")] = True
for _w in _ROLE_RESERVED:  # z-plurals as parts: adminzteam
    _WORD_PARTS[_fold(_w + "z")] = True
_MAX_PART_LEN = max(len(p) for p in _WORD_PARTS)
_STRONG_PART_RE = re.compile("|".join(
    re.escape(p) for p, strong in sorted(
        _WORD_PARTS.items(), key=lambda kv: -len(kv[0])) if strong))
# Parts indexed by first letter: the DP only tries parts that
# can start at each position instead of slicing every length.
_WORD_PARTS_BY_FIRST: dict[str, list] = {}
for _part, _strong in _WORD_PARTS.items():
    _WORD_PARTS_BY_FIRST.setdefault(_part[0], []).append(
        (_part, _strong))


def _word_break(word: str) -> bool:
    return _word_break_folded(_fold(word))


def _word_break_folded(folded: str) -> bool:
    if len(folded) < 5:
        return False
    # Quick reject: a decomposition's strong part is a substring.
    if not _STRONG_PART_RE.search(folded):
        return False
    # reachable[pos] = bitmask over (has_strong, parts capped at
    # 2) states, bit index has_strong * 3 + count.
    reachable = [0] * (len(folded) + 1)
    reachable[0] = 1  # (False, 0)
    for pos in range(len(folded)):
        mask = reachable[pos]
        if not mask:
            continue
        for part, strong in _WORD_PARTS_BY_FIRST.get(folded[pos], ()):
            end = pos + len(part)
            if end <= len(folded) and folded.startswith(part, pos):
                reachable[end] |= _WORD_BREAK_TRANSITIONS[mask][strong]
    return bool(reachable[len(folded)] & (1 << 5))  # (True, >=2)


# _WORD_BREAK_TRANSITIONS[mask][strong] = mask after adding one
# part (strong or not) to every state in mask.
def _word_break_transition(mask: int, strong: bool) -> int:
    out = 0
    for state in range(6):
        if mask >> state & 1:
            out |= 1 << ((bool(state // 3) or strong) * 3
                         + min(2, state % 3 + 1))
    return out


_WORD_BREAK_TRANSITIONS = [
    [_word_break_transition(mask, strong)
     for strong in (False, True)]
    for mask in range(64)]


# Leet digits with two readings: the skeleton folds each to one
# letter (2->z, 6->b, 7->t), so fused compounds using the other
# reading (2upportteam, billin6team, he7pdeskteam) dodged the
# skeleton/compound checks even though the boundary regexes
# (which list both readings) caught the exact/prefix forms.
# Generate the reading variants for skeleton/word-break matching.
# Bounded at six ambiguous digits (64 variants); a fused compound
# needing more is an accepted negative (boundary forms are still
# caught by the regexes at any count).
_AMBIGUOUS_LEET = {"2": ("z", "s"), "6": ("b", "g"), "7": ("t", "l")}


def _ambiguous_variants(word: str) -> list:
    positions = [i for i, ch in enumerate(word)
                 if ch in _AMBIGUOUS_LEET]
    if not positions or len(positions) > 6:
        return [word]
    variants = []
    for readings in itertools.product(
            *(_AMBIGUOUS_LEET[word[i]] for i in positions)):
        chars = list(word)
        for i, reading in zip(positions, readings):
            chars[i] = reading
        variants.append("".join(chars))
    return variants


def _variant_reserved(variant: str, allow_run: bool = True) -> bool:
    """Skeleton / run-collapse / word-break checks for one
    reading variant, sharing a single base+ligature fold (and,
    when no ``l`` is present, a single run-collapse form set:
    the skeleton is then exactly the run-collapsed form)."""
    base = _base_form(variant)
    ligature = _ligature_fold(base)
    cand_len = len(base)  # leet fold is 1:1, separators deleted
    has_digit = any(ch.isdigit() for ch in variant)
    run_forms = _run_collapsed_from_base(base, ligature)
    skeletons = run_forms if "l" not in base \
        else _skeletons_from_base(base, ligature)
    if _skeleton_match_forms(
            skeletons, cand_len, has_digit,
            (_RESERVED_SKELETON_LENGTHS, _ROLE_SKELETON_LENGTHS,
             _COMPOUND_SKELETON_LENGTHS)):
        return True
    if allow_run and _run_collapsed_match_forms(run_forms, cand_len,
                                                has_digit):
        return True
    return _word_break_folded(ligature.replace("l", "i"))

def _confusable_fold(name: str) -> str:
    """Homoglyph / accent / invisible fold for the reserved
    check only: Cyrillic/Greek/Armenian lookalikes map to their
    Latin glyph, combining marks and format/invisible
    characters drop out (``ádmin`` / ``admin<acute>`` /
    ``adm<ZWSP>in`` / ``admin<VS16>`` all fold to ``admin``).
    The username charset rejects these spellings outright; this
    fold stops a raw reserved check from waving them through."""
    out = []
    for ch in unicodedata.normalize("NFKD", name):
        if ch in _INVISIBLE_CHARS \
                or unicodedata.category(ch).startswith("M") \
                or unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out).translate(_HOMOGLYPHS)


def is_reserved_username(normalized: str) -> bool:
    """True for reserved names and obvious impersonation variants.

    Blocks ``admin``, ``a.d.m.i.n``, ``adm1n``, ``admin-team``,
    ``support123``, fused compounds and their segment/digit-affixed
    and multi-word forms (``x-adminteam``, ``adminteam123``,
    ``adminteamhelp``, ``customersupport``), separator variants
    of every reserved word (``t.e.a.m``, ``sign-up``, ``log-in``),
    repeated-letter runs of any length (``aaaadmin``,
    ``suppportlive``), digit-insertion splits (``a1dmin``),
    adjacent-transposition typosquats (``amdin``, ``supprot``)
    and one-letter deletions of long strong words (``supprt``,
    ``offical``);
    allows unrelated names that merely contain a reserved
    substring (``badminton``, ``roverfan``), generic words with
    suffixes (``user-5``) and generic skeleton collisions
    (``bing``, ``modes``).
    Input is expected to be normalised, but presentation variants
    are folded defensively the same way normalize_username folds
    them (NFKC, ASCII trim, casefold): checking the raw spelling
    "ＡＤＭＩＮ" / " admin " used to answer False for a name that
    normalises to "admin". Homoglyph, combining-mark and
    invisible-character spellings (Cyrillic ``аdmin``, ``admın``,
    ``ádmin``, ``adm<ZWSP>in``) fold the same way: the username
    charset rejects them, but this check must not wave a visual
    ``admin`` through. Non-string / oversized input is
    rejected, never crashed on.
    """
    if not isinstance(normalized, str) \
            or str.__len__(normalized) > 30:
        raise ValueError("invalid username")
    name = unicodedata.normalize(
        "NFKC", _plain_str(normalized)).strip(
            " \t\r\n\f\v").casefold()
    if len(name) > 30:
        raise ValueError("invalid username")
    if _reserved_core(name):
        return True
    if name.isascii():
        return False  # confusable fold only changes non-ASCII
    folded = _confusable_fold(name)
    return folded != name and len(folded) <= 90 \
        and _reserved_core(folded)


def _reserved_core(name: str) -> bool:
    if name in RESERVED:
        return True
    # Separator-only skeleton against every reserved word:
    # t.e.a.m / sign-up / a.c.c.o.u.n.t cannot dodge the exact list,
    # while user-5 (skeleton "user5") and team-1 stay claimable.
    if name.translate(_SEP_DELETE) in RESERVED:
        return True
    if _PREFIX_RESERVED_RE.match(name):
        return True
    # Segment anywhere and role plural (boundary-delimited forms).
    if _SEGMENT_RESERVED_RE.search(name) \
            or _PLURAL_RESERVED_RE.search(name):
        return True
    # Fused compounds and confusable variants, checked on the whole
    # name with separators removed, on each separator segment, and
    # with leading/trailing digit runs stripped from each: a
    # compound does not stop impersonating because it sits in a
    # segment (x-adminteam, adminteam-x) or carries digits
    # (adminteam123, 123adminteam), which the exact-skeleton check
    # on the whole name alone let straight past. Ambiguous-leet
    # readings and multi-word decomposition are checked per
    # candidate as well (2upportteam, adminteamhelp).
    # Both stripped and unstripped forms: stripping must not eat
    # a leet digit that is part of the word (2upportteam,
    # 6illingteam), and not stripping must not let affix digits
    # hide the compound (adminteam123). A digit run of three or
    # more is a number, not leet letters, though: decoding it
    # letter-by-letter turned the generic user13641 into
    # user+legal (1=i, 3=e, 6=g, 4=a, 1=i) and team13641 likewise.
    # Long runs therefore split the candidate instead of decoding.
    raw_candidates = {name.translate(_SEP_DELETE)}
    raw_candidates.update(seg for seg in re.split(r"[._-]", name) if seg)
    candidates = set()
    for raw in raw_candidates:
        candidates.add(re.sub(r"^\d+|\d+$", "", raw))
        # Digits inserted inside the word split it the way
        # separators do (a1dmin, s1upport, r1over were claimable:
        # the obfuscated regex only allows separators between
        # letters, and a digit is a boundary there). Removing
        # digits entirely also covers the affix forms; generic
        # names stay claimable (user123 -> user, roverfan123 ->
        # roverfan, sup2portive -> supportive).
        candidates.add(re.sub(r"\d", "", raw))
        if re.search(r"\d{3,}", raw):
            candidates.update(
                re.sub(r"^\d+|\d+$", "", part)
                for part in re.split(r"\d{3,}", raw))
        else:
            candidates.add(raw)
    seen_variants: set = set()
    for cand in candidates:
        if not cand:
            continue
        if cand in _DELETION_VARIANTS:
            return True
        for variant in _ambiguous_variants(cand):
            if variant in seen_variants:
                continue
            seen_variants.add(variant)
            if _variant_reserved(variant, allow_run=len(variant) >= 3):
                return True
        # Adjacent-transposition typosquats (amdin, supprot,
        # rovre, ofifcial, amdinteam): swapping one adjacent pair
        # back must not produce a reserved word/compound. Length
        # >= 5 keeps generic short names (roto, pai, hero) out;
        # letter-preserving swaps cannot turn a generic name into
        # a compound it does not already spell (badminton,
        # roverfan, supportive, bingteam stay claimable).
        if len(cand) >= 5 \
                and "".join(sorted(cand)) \
                in _TRANSPOSITION_SIGNATURES:
            for i in range(len(cand) - 1):
                # Letter-letter swaps only: swapping digits
                # turned the generic user70 into user07, whose
                # leet reading skeleton-matches user+root.
                if cand[i] == cand[i + 1] \
                        or not (cand[i].isalpha()
                                and cand[i + 1].isalpha()):
                    continue
                swapped = cand[:i] + cand[i + 1] + cand[i] \
                    + cand[i + 2:]
                if swapped in seen_variants:
                    continue
                seen_variants.add(swapped)
                if _variant_reserved(swapped):
                    return True
    return False


def normalize_username(raw: str) -> str:
    """Canonical username, or ValueError (input never echoed)."""
    if not isinstance(raw, str) \
            or str.__len__(raw) > _MAX_USERNAME_RAW:
        raise ValueError("invalid username")
    raw = _plain_str(raw)
    # Trim ASCII whitespace only: str.strip() would also strip
    # \x1c-\x1f control characters hiding at the edges. (Unicode
    # spaces such as NBSP become plain spaces under NFKC first.)
    s = unicodedata.normalize("NFKC", raw).strip(" \t\r\n\f\v").casefold()
    if not _USERNAME_RE.match(s):
        raise ValueError("invalid username")
    return s


def normalize_email(raw: str) -> str:
    """Canonical email, or ValueError (input never echoed).

    Policy: ASCII local part (SMTPUTF8 is not assumed), casefolded —
    every major provider treats it case-insensitively in practice.
    Dots/plus-tags are NOT stripped: that is Gmail-specific and
    stripping globally would merge distinct mailboxes elsewhere.
    Domain is IDNA-encoded so unicode and punycode forms collide —
    including punycode TLDs (``xn--...``), which a naive
    ``tld.isalpha()`` check wrongly rejects.

    Known stdlib limit: Python's ``idna`` codec is IDNA-2003, which
    maps e.g. ``ß`` to ``ss``. Production should use UTS-46
    non-transitional processing; documented in the design doc.
    """
    if not isinstance(raw, str) or str.__len__(raw) > _MAX_EMAIL_RAW:
        raise ValueError("invalid email")
    raw = _plain_str(raw)
    s = unicodedata.normalize("NFKC", raw).strip(" \t\r\n\f\v").casefold()
    if len(s) > 254 or s.count("@") != 1:
        raise ValueError("invalid email")
    local, domain = s.split("@")
    # UTS-46 maps the ideographic full stop to a label separator
    # (NFKC already folds the halfwidth form to it, and the
    # fullwidth / one-dot-leader forms straight to "."). Without
    # this, "exam。ple.com" canonicalised via the IDNA codec but
    # "example。com" was rejected for having no ASCII dot -- the
    # same separator accepted in one position, refused in another.
    domain = domain.replace("\u3002", ".")
    if (not local or len(local) > 64
            or any(ch not in _EMAIL_LOCAL_CHARS for ch in local)
            or local.startswith(".") or local.endswith(".")
            or ".." in local):
        raise ValueError("invalid email")
    if (not domain or len(domain) > 253 or "." not in domain
            or domain.startswith((".", "-")) or domain.endswith((".", "-"))
            or ".." in domain or "_" in domain
            or any(ch.isspace() or ch in _INVISIBLE_CHARS
                   or unicodedata.category(ch).startswith("C")
                   for ch in domain)):
        # Invisible characters included: nameprep maps variation
        # selectors / Mongolian FVS / CGJ to nothing, so
        # "exam<VS16>ple.com" silently canonicalised to
        # "example.com" while its punycode spelling was rejected.
        raise ValueError("invalid email")
    labels = domain.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid email")
    if any(unicodedata.category(label[0]).startswith("M")
           for label in labels):
        # A label may not start with a combining mark (UTS-46 /
        # IDNA2008); IDNA-2003 happily punycodes "\u0301example".
        raise ValueError("invalid email")
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid email") from exc
    ascii_labels = ascii_domain.split(".")
    decoded_labels = []
    for label in ascii_labels:
        if (not label or len(label) > 63 or label.startswith("-")
                or label.endswith("-")
                or any(not (ch.isascii() and (ch.isalnum() or ch == "-"))
                       for ch in label)):
            raise ValueError("invalid email")
        if label.startswith("xn--"):  # must be real punycode, not a fake
            try:
                decoded = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError) as exc:
                raise ValueError("invalid email") from exc
            if not decoded or decoded.startswith(("-", ".", " ")) \
                    or decoded.endswith(("-", ".", " ")) \
                    or unicodedata.category(decoded[0]).startswith("M") \
                    or any(ch.isspace() or ch in ".。．｡․"
                           or ch in _INVISIBLE_CHARS
                           or unicodedata.category(ch).startswith("C")
                           for ch in decoded):
                # Punycode form of a label the unicode form would
                # reject or split (leading combining mark, controls,
                # label separators -- the IDNA codec happily decodes
                # a label containing "。" that the unicode spelling
                # treats as two labels): both spellings must agree,
                # or one is a bypass.
                raise ValueError("invalid email")
            # Agreement in full: the decoded label, run through the
            # same NFKC/casefold/IDNA pipeline as a unicode label,
            # must re-encode to this exact punycode label. The
            # IDNA-2003 codec's own round-trip check uses Unicode
            # 3.2 nameprep, so it happily preserves characters the
            # modern pipeline folds -- modifier letters (aaᴬbb ->
            # aaabb) and post-3.2 case pairs (aaᲀbb) -- letting the
            # punycode spelling claim a second identity for a
            # domain the unicode spelling canonicalises elsewhere.
            # (Comparing the re-encoded label, not requiring the
            # decoded label itself to be a casefold fixed point,
            # keeps Cherokee labels valid: their lowercase forms
            # casefold to uppercase, which re-encodes to the same
            # punycode.)
            try:
                reencoded = unicodedata.normalize(
                    "NFKC", decoded).casefold().encode(
                        "idna").decode("ascii")
            except (UnicodeError, ValueError) as exc:
                raise ValueError("invalid email") from exc
            if reencoded != label:
                raise ValueError("invalid email")
            decoded_labels.append(decoded)
        else:
            decoded_labels.append(label)
    if len(ascii_domain) > 253 or len(local) + 1 + len(ascii_domain) > 254:
        raise ValueError("invalid email")
    tld = ascii_labels[-1]
    if len(tld) < 2 or tld.isdigit() or (
            not tld.startswith("xn--") and not tld.isalpha()):
        raise ValueError("invalid email")
    if tld.startswith("xn--"):
        # The TLD rules apply to the decoded label too: the ASCII
        # length/digit checks above cannot see that "xn--9ca" is a
        # one-character TLD, "xn--9hbcd" is all Arabic-Indic digits,
        # or "xn--1-bga" starts with a digit. Real IDN TLDs are
        # letters (with combining marks after a base letter).
        decoded_tld = decoded_labels[-1]
        if len(decoded_tld) < 2 \
                or not unicodedata.category(decoded_tld[0]).startswith("L") \
                or any(not unicodedata.category(ch).startswith(("L", "M"))
                       for ch in decoded_tld):
            raise ValueError("invalid email")
    return f"{local}@{ascii_domain}"


def canonical_key(kind: str, raw: str) -> str:
    """Normalised, kind-prefixed identity key (namespaces never collide)."""
    if isinstance(kind, str):
        kind = _plain_str(kind)  # subclass __eq__ must not reroute
    if kind == "username":
        return "u:" + normalize_username(raw)
    if kind == "email":
        return "e:" + normalize_email(raw)
    raise ValueError("unknown kind")


# --------------------------------------------------------------------------
# Bloom filter: O(k) probes, ~9.6 bits/key at 1% FP, no false negatives
# --------------------------------------------------------------------------

class BloomFilter:
    """Power-of-two Bloom filter with double hashing (Kirsch-Mitzenmacher).

    One keyed BLAKE2b digest yields both hashes; the stride is forced
    odd so probes cycle through the whole array. Positions use a mask
    instead of modulo. Saturation is detectable, and the store can
    rebuild a larger filter from the exact store — a saturated filter
    degrades to extra exact lookups, never to wrong answers.
    """

    __slots__ = ("capacity", "fp_rate", "m_bits", "k", "_bits", "count",
                 "_key", "_lock", "_set_bits")

    def __init__(self, capacity: int, fp_rate: float = 0.01,
                 key: bytes = b""):
        # Exact numeric types throughout: an int/float subclass
        # with lying comparisons bypassed every range check below
        # (a 10-year TTL under a 1-hour cap, a capacity that
        # allocated gigabytes). bool is excluded by exact type.
        if type(capacity) is not int \
                or not 16 <= capacity <= 100_000_000:
            raise ValueError("capacity must be an int in [16, 100_000_000]")
        if type(fp_rate) not in (int, float) \
                or not 1e-6 <= fp_rate <= 0.25:  # range first: isfinite(huge int) overflows
            raise ValueError("fp_rate must be in [1e-6, 0.25]")
        if not isinstance(key, (bytes, bytearray)):
            raise ValueError("key must be at most 64 bytes")
        key = bytes(key)  # real content/length, subclass __len__ lies
        if len(key) > 64:
            # BLAKE2b keys are at most 64 bytes; reject here instead
            # of crashing on the first add/contains.
            raise ValueError("key must be at most 64 bytes")
        optimal_m = -capacity * math.log(fp_rate) / (math.log(2) ** 2)
        self.m_bits = 1 << max(6, math.ceil(math.log2(optimal_m)))
        self.k = max(1, min(32, round((self.m_bits / capacity) * math.log(2))))
        self.capacity = capacity
        self.fp_rate = float(fp_rate)
        self._bits = bytearray(self.m_bits // 8)
        self.count = 0
        self._set_bits = 0  # maintained in add(): fill_ratio is O(1)
        self._key = key
        # Guards the read-modify-write on _bits and count so the
        # filter is safe to share between threads on its own (the
        # store additionally serialises per shard). Without it, two
        # concurrent adds can lose a bit -- a false negative.
        self._lock = threading.Lock()

    def _hashes(self, item: str) -> tuple[int, int]:
        if not isinstance(item, str) or str.__len__(item) > 4096:
            raise ValueError("bloom item must be a bounded string")
        item = _plain_str(item)
        digest = hashlib.blake2b(item.encode("utf-8"), digest_size=16,
                                 key=self._key).digest()
        return (int.from_bytes(digest[:8], "big"),
                int.from_bytes(digest[8:], "big") | 1)  # odd stride

    def add(self, item: str) -> None:
        h1, h2 = self._hashes(item)
        mask, pos = self.m_bits - 1, h1 & (self.m_bits - 1)
        with self._lock:
            bits, already_present = self._bits, True
            for _ in range(self.k):
                if not bits[pos >> 3] >> (pos & 7) & 1:
                    already_present = False
                    bits[pos >> 3] |= 1 << (pos & 7)
                    self._set_bits += 1
                pos = (pos + h2) & mask
            if not already_present:
                # Duplicate adds (or a distinct item whose bits were
                # all set) leave filter state and the true FP rate
                # unchanged, so count must not grow for them --
                # otherwise reserve/release cycles on one name would
                # inflate count and falsely report saturation.
                self.count += 1

    def __contains__(self, item: str) -> bool:
        h1, h2 = self._hashes(item)
        mask, pos = self.m_bits - 1, h1 & (self.m_bits - 1)
        with self._lock:
            bits = self._bits
            for _ in range(self.k):
                if not bits[pos >> 3] >> (pos & 7) & 1:
                    return False  # early exit: most free names die on probe 1
                pos = (pos + h2) & mask
            return True

    @property
    def fill_ratio(self) -> float:
        # O(1) from the maintained set-bit count: scanning the
        # whole bit array under the lock stalled every concurrent
        # add/contains on a large filter for the scan's duration.
        with self._lock:
            return self._set_bits / self.m_bits

    @property
    def estimated_fp_rate(self) -> float:
        return (1.0 - math.exp(-self.k * self.count / self.m_bits)) ** self.k

    @property
    def is_saturated(self) -> bool:
        """Past design capacity: FP rate is degrading; rebuild bigger."""
        return self.count > self.capacity


# --------------------------------------------------------------------------
# Sharded store
# --------------------------------------------------------------------------

def _validate_owner(owner: str) -> str:
    # Owner must be an authenticated principal id from upstream auth;
    # this prototype only bounds its shape.
    if not isinstance(owner, str) \
            or not 1 <= str.__len__(owner) <= 128:
        raise ValueError("owner must be a bounded non-empty string")
    owner = _plain_str(owner)
    if owner != owner.strip() \
            or any(ch in _INVISIBLE_CHARS
                   or unicodedata.category(ch).startswith("C")
                   for ch in owner):
        raise ValueError("owner must be a bounded non-empty string")
    return owner


def _validate_token(token: str) -> str:
    """Validate shape; the store HMACs it under a per-store secret
    before storage, so a leaked reservation table does not allow
    offline dictionary attacks against weak caller-chosen tokens
    the way a bare unsalted SHA-256 would."""
    if not isinstance(token, str) \
            or not 16 <= str.__len__(token) <= 256:
        raise ValueError("reservation token must be 16-256 chars")
    token = _plain_str(token)
    if any(ch in _INVISIBLE_CHARS
           or unicodedata.category(ch).startswith("C") for ch in token):
        raise ValueError("reservation token must be 16-256 chars")
    return token


class _Shard:
    __slots__ = ("lock", "exact", "bloom", "reservations",
                 "reservation_heap", "tombstones",
                 "tombstone_heap", "claim_tokens", "counters")

    def __init__(self, bloom_capacity: int, fp_rate: float, key: bytes):
        self.lock = threading.Lock()
        self.exact: dict[str, str] = {}
        self.bloom = BloomFilter(bloom_capacity, fp_rate, key=key)
        # key -> (token HMAC, expiry, first reserved at)
        self.reservations: dict[str, tuple[bytes, float, float]] = {}
        self.reservation_heap: list[tuple[float, str]] = []  # (expiry, key)
        self.tombstones: dict[str, tuple[str, float]] = {}  # key->(owner,until)
        self.tombstone_heap: list[tuple[float, str]] = []  # (until, key)
        # key -> token HMAC that converted the reservation, so an
        # idempotent confirm retry must present the SAME token;
        # knowing the owner id alone must not confirm anything.
        self.claim_tokens: dict[str, bytes] = {}
        self.counters = {"bloom_negative": 0, "exact_lookups": 0,
                         "claims_won": 0, "claims_lost": 0}


# Eager-allocation ceilings for one process: each parameter is
# bounded on its own, but their product is what gets allocated.
# 2**33 Bloom bits = 1 GiB of bit arrays; 2**20 ring points.
_MAX_TOTAL_BLOOM_BITS = 1 << 33
_MAX_RING_POINTS = 1 << 20


def _bloom_m_bits(capacity, fp_rate):
    """m_bits BloomFilter would use, or None if params are invalid
    (in which case BloomFilter itself raises the precise error)."""
    if type(capacity) is not int \
            or not 16 <= capacity <= 100_000_000 \
            or type(fp_rate) not in (int, float) \
            or not 1e-6 <= fp_rate <= 0.25:  # range first: isfinite(huge int) overflows
        return None
    optimal_m = -capacity * math.log(fp_rate) / (math.log(2) ** 2)
    return 1 << max(6, math.ceil(math.log2(optimal_m)))


class ShardedUniquenessStore:
    """N shards behind a consistent-hash ring; per-shard Bloom + exact.

    Production mapping: shard = partition of a KV/SQL store with a
    UNIQUE constraint on the key; the per-shard lock models the
    serialisation that constraint gives a single key. The ring models
    consistent hashing: growing N -> N+1 remaps ~1/(N+1) of keys.
    """

    def __init__(self, num_shards: int = 64,
                 bloom_capacity_per_shard: int = 100_000,
                 fp_rate: float = 0.01,
                 routing_key: bytes | None = None,
                 vnodes_per_shard: int = 128,
                 max_reservations_per_shard: int = 10_000,
                 max_reservation_ttl_s: float = 3600.0,
                 max_tombstones_per_shard: int | None = None,
                 clock=time.monotonic):
        if type(num_shards) is not int \
                or not 1 <= num_shards <= 4096:
            raise ValueError("num_shards must be an int in [1, 4096]")
        if type(vnodes_per_shard) is not int \
                or not 1 <= vnodes_per_shard <= 1024:
            raise ValueError("vnodes_per_shard must be an int in [1, 1024]")
        if type(max_reservations_per_shard) is not int \
                or not 1 <= max_reservations_per_shard <= 1_000_000:
            raise ValueError("max_reservations_per_shard out of range")
        if type(max_reservation_ttl_s) not in (int, float) \
                or not 0 < max_reservation_ttl_s <= 86_400:
            raise ValueError("max_reservation_ttl_s out of range")
        if max_tombstones_per_shard is None:
            # Auto-scale so many-shard configs stay constructible:
            # 100k/shard at <=64 shards, less per shard beyond that.
            max_tombstones_per_shard = min(
                100_000, max(1, (1 << 23) // num_shards))
        if type(max_tombstones_per_shard) is not int \
                or not 1 <= max_tombstones_per_shard <= 1_000_000:
            raise ValueError("max_tombstones_per_shard out of range")
        if not callable(clock):
            raise ValueError("clock must be callable")
        if routing_key is not None:
            if not isinstance(routing_key, (bytes, bytearray)):
                raise ValueError("routing_key must be 16-64 bytes")
            # Real content/length: a subclass __len__ lie accepted
            # a 4-byte routing key (weak keyed hashing).
            routing_key = bytes(routing_key)
            if not 16 <= len(routing_key) <= 64:
                raise ValueError("routing_key must be 16-64 bytes")
        if num_shards * max_tombstones_per_shard > (1 << 23):
            raise ValueError(
                "total tombstone capacity too large for one process")
        if num_shards * max_reservations_per_shard > (1 << 23):
            # Reservations are unauthenticated holds, so their total
            # is bounded like tombstones: per-shard caps alone let
            # 4096 shards x 1M holds promise ~4B in-memory entries.
            raise ValueError(
                "total reservation capacity too large for one process")
        if num_shards * vnodes_per_shard > _MAX_RING_POINTS:
            raise ValueError("num_shards * vnodes_per_shard too large")
        m_bits = _bloom_m_bits(bloom_capacity_per_shard, fp_rate)
        if m_bits is not None \
                and num_shards * m_bits > _MAX_TOTAL_BLOOM_BITS:
            raise ValueError(
                "total Bloom allocation too large for one process; "
                "use fewer shards or a smaller per-shard capacity")
        self._key = routing_key if routing_key else b""
        self._shards = [_Shard(bloom_capacity_per_shard, fp_rate, self._key)
                        for _ in range(num_shards)]
        self._fp_rate = float(fp_rate)
        self._max_reservations = max_reservations_per_shard
        self._max_ttl = float(max_reservation_ttl_s)
        self._max_tombstones = max_tombstones_per_shard
        self._token_key = secrets.token_bytes(32)
        self._clock = clock
        ring = []
        for idx in range(num_shards):
            for v in range(vnodes_per_shard):
                ring.append((self._hash(f"shard:{idx}:{v}"), idx))
        ring.sort()
        self._ring_points = [p for p, _ in ring]
        self._ring_shards = [s for _, s in ring]

    # -- routing -------------------------------------------------------
    def _hash(self, text: str) -> int:
        return int.from_bytes(
            hashlib.blake2b(text.encode("utf-8"), digest_size=8,
                            key=self._key).digest(), "big")

    def shard_index_for(self, kind: str, raw: str) -> int:
        """Ops/testing visibility into routing (keyed if configured)."""
        return self._shard_index(canonical_key(kind, raw))

    def _shard_index(self, key: str) -> int:
        pos = bisect.bisect_left(self._ring_points, self._hash(key))
        return self._ring_shards[pos % len(self._ring_shards)]

    def _shard_for(self, key: str) -> _Shard:
        return self._shards[self._shard_index(key)]

    def _now(self) -> float:
        now = self._clock()
        if type(now) not in (int, float) \
                or abs(now) > 1e12 or not math.isfinite(now):
            raise RuntimeError("clock returned an implausible value")
        return float(now)

    @staticmethod
    def _expiry(now: float, delta_s: float) -> float:
        expiry = now + float(delta_s)
        if not math.isfinite(expiry):
            raise RuntimeError("expiry overflowed")
        if delta_s > 0 and expiry <= now:
            # A positive but tiny TTL/cooldown (1e-320, or anything
            # below the float spacing at a large clock value) rounds
            # back to `now`: the reservation would report success
            # yet already be expired, and a deletion cooldown would
            # protect for zero time. Hold for one float tick instead.
            expiry = math.nextafter(now, math.inf)
        return expiry

    def _token_hash(self, token: str) -> bytes:
        return hmac.new(self._token_key,
                        _validate_token(token).encode("utf-8"),
                        hashlib.sha256).digest()

    @staticmethod
    def _purge_expired(shard: _Shard, now: float) -> int:
        """Drop expired reservations/tombstones, heap-driven.

        Cost is proportional to expired (plus stale) heap entries,
        not to the live population: reserve-at-cap and
        release-at-tombstone-cap call this under the shard lock,
        and a full dict scan there let an attacker who filled a
        shard to its cap force an O(cap) scan -- 10k-1M entries,
        depending on configuration -- on every further attempt,
        stalling the shard. Heap entries may be stale (refreshed,
        released, converted or lazily deleted holds); an entry
        only deletes the live record if the expiry still matches.
        Every live record has a heap entry, so nothing expired is
        missed: the heap top is the earliest expiry outstanding.
        """
        purged = 0
        heap = shard.reservation_heap
        while heap and heap[0][0] <= now:
            expiry, key = heapq.heappop(heap)
            res = shard.reservations.get(key)
            if res is not None and res[1] == expiry:
                del shard.reservations[key]
                purged += 1
        heap = shard.tombstone_heap
        while heap and heap[0][0] <= now:
            until, key = heapq.heappop(heap)
            tomb = shard.tombstones.get(key)
            if tomb is not None and tomb[1] == until:
                del shard.tombstones[key]
                purged += 1
        return purged

    # -- advisory availability -----------------------------------------
    def check_available(self, kind: str, raw: str) -> bool:
        """Internal advisory check. True if free right now.

        A concurrent claim may still win; correctness never depends on
        this. Do NOT expose this directly for email (enumeration) —
        use public_check() at the API edge.
        """
        key = canonical_key(kind, raw)
        if key.startswith("u:") and is_reserved_username(key[2:]):
            return False
        shard = self._shard_for(key)
        with shard.lock:
            if key not in shard.bloom:
                shard.counters["bloom_negative"] += 1
                return True
            shard.counters["exact_lookups"] += 1
            return self._is_free_locked(shard, key)

    def _is_free_locked(self, shard: _Shard, key: str,
                        now: float | None = None,
                        owner: str | None = None) -> bool:
        if key in shard.exact:
            return owner is not None and shard.exact[key] == owner
        # Lazy clock: only an expiry decision needs the time. A
        # failing/implausible clock must not break the answer for
        # a plainly claimed (or plainly free) name.
        if now is None and (key in shard.reservations
                            or key in shard.tombstones):
            now = self._now()
        res = shard.reservations.get(key)
        if res:
            if res[1] > now:
                return False
            del shard.reservations[key]  # expired: lazy cleanup
        tomb = shard.tombstones.get(key)
        if tomb:
            if tomb[1] > now:
                return owner is not None and tomb[0] == owner
            del shard.tombstones[key]
        return True

    def public_check(self, kind: str, raw: str) -> str:
        """API-edge answer that never leaks email existence.

        Returns "available" / "taken" for usernames (public by nature),
        "generic" for any well-formed email (taken or not — the
        verification mail settles it privately), "invalid" for
        malformed input of either kind (format is not a secret).
        """
        if isinstance(kind, str):
            kind = _plain_str(kind)
        if kind not in ("username", "email"):
            raise ValueError("unknown kind")
        try:
            key = canonical_key(kind, raw)
        except ValueError:
            return "invalid"
        if kind == "email":
            return "generic"
        if is_reserved_username(key[2:]):
            return "taken"
        shard = self._shard_for(key)
        with shard.lock:
            if key not in shard.bloom:
                shard.counters["bloom_negative"] += 1
                return "available"
            shard.counters["exact_lookups"] += 1
            free = self._is_free_locked(shard, key)
        return "available" if free else "taken"

    # -- atomic claim ----------------------------------------------------
    def claim(self, kind: str, raw: str, owner: str,
              reservation_token: str | None = None) -> bool:
        """Atomically claim; True iff this owner holds the key after.

        Idempotent for the same owner (safe retry). A live reservation
        blocks a plain claim even from the eventual owner — pass the
        reservation token (or confirm_reservation) to convert it, so
        knowing/guessing an owner id is never enough to steal a hold.
        """
        owner = _validate_owner(owner)
        key = canonical_key(kind, raw)
        if key.startswith("u:") and is_reserved_username(key[2:]):
            return False
        token_hash = (self._token_hash(reservation_token)
                      if reservation_token is not None else None)
        shard = self._shard_for(key)
        with shard.lock:
            if shard.exact.get(key) == owner:
                # Idempotent retry -- but a supplied token must be the
                # one that converted the reservation, not any string.
                # No clock read: this answer needs no expiry decision,
                # so a failing clock cannot break a safe retry.
                return token_hash is None or (
                    key in shard.claim_tokens and hmac.compare_digest(
                        shard.claim_tokens[key], token_hash))
            if key in shard.exact:
                shard.counters["claims_lost"] += 1
                return False
            now = self._now()
            res = shard.reservations.get(key)
            if (
                    res and res[1] > now and not (
                        token_hash is not None
                        and hmac.compare_digest(res[0], token_hash))):
                shard.counters["claims_lost"] += 1
                return False
            tomb = shard.tombstones.get(key)
            if tomb and tomb[1] > now and tomb[0] != owner:
                shard.counters["claims_lost"] += 1
                return False
            shard.exact[key] = owner
            shard.bloom.add(key)
            shard.reservations.pop(key, None)
            shard.tombstones.pop(key, None)
            if token_hash is not None:
                # Record any token presented on the winning claim,
                # not only a live-reservation conversion: a claim
                # presenting a token whose reservation had just
                # expired (or never existed) succeeded but its
                # identical retry then failed the token check, so
                # a timeout retry reported "lost" to the winner.
                # The idempotent path above never records a token,
                # so adding one to a plain claim still confirms
                # nothing for a stranger who knows the owner id.
                shard.claim_tokens[key] = token_hash
            else:
                shard.claim_tokens.pop(key, None)
            shard.counters["claims_won"] += 1
            return True

    # -- reservations (TTL, anti-squat, capped) --------------------------
    def reserve(self, kind: str, raw: str, token: str,
                ttl_s: float = 900) -> bool:
        """Hold a name for ttl_s. False if claimed/held/cap reached.

        Refreshing with the same token cannot extend the total hold
        past max_reservation_ttl_s from the FIRST reservation --
        otherwise periodic refresh squats a name forever and the
        TTL anti-squat guarantee is meaningless.
        """
        token_hash = self._token_hash(token)
        if type(ttl_s) not in (int, float) \
                or not 0 < ttl_s <= self._max_ttl:
            raise ValueError("ttl_s must be positive and within the cap")
        key = canonical_key(kind, raw)
        if key.startswith("u:") and is_reserved_username(key[2:]):
            return False
        shard = self._shard_for(key)
        with shard.lock:
            now = self._now()
            if not self._is_free_locked(shard, key, now):
                res = shard.reservations.get(key)
                if not (res and res[1] > now
                        and hmac.compare_digest(res[0], token_hash)):
                    return False
                # Same-token refresh, capped at first_seen + max_ttl,
                # and never shortening the existing hold: with the
                # clock stepped backwards, now + ttl fell before the
                # original expiry and a refresh silently cut the
                # hold short, freeing the name early.
                expiry = max(res[1], min(self._expiry(now, ttl_s),
                                         res[2] + self._max_ttl))
                if expiry <= now:
                    return False  # total hold budget exhausted
                shard.reservations[key] = (token_hash, expiry, res[2])
            else:
                if len(shard.reservations) >= self._max_reservations:
                    self._purge_expired(shard, now)
                    if len(shard.reservations) >= self._max_reservations:
                        return False  # reservation-flood cap
                expiry = self._expiry(now, ttl_s)
                shard.reservations[key] = (token_hash, expiry, now)
            heapq.heappush(shard.reservation_heap, (expiry, key))
            if len(shard.reservation_heap) \
                    > 2 * len(shard.reservations) + 1024:
                shard.reservation_heap = [
                    (exp, k) for k, (_, exp, _)
                    in shard.reservations.items()]
                heapq.heapify(shard.reservation_heap)
            shard.bloom.add(key)
            return True

    def confirm_reservation(self, kind: str, raw: str, token: str,
                            owner: str) -> bool:
        """Convert a live reservation into a claim. Idempotent per owner."""
        owner = _validate_owner(owner)
        token_hash = self._token_hash(token)
        key = canonical_key(kind, raw)
        if key.startswith("u:") and is_reserved_username(key[2:]):
            return False
        shard = self._shard_for(key)
        with shard.lock:
            if shard.exact.get(key) == owner:
                # Idempotent retry only with the converting token;
                # owner-id knowledge alone confirms nothing.
                return key in shard.claim_tokens and hmac.compare_digest(
                    shard.claim_tokens[key], token_hash)
            now = self._now()  # one snapshot for every expiry check
            res = shard.reservations.get(key)
            tomb = shard.tombstones.get(key)
            if not res or res[1] <= now \
                    or not hmac.compare_digest(res[0], token_hash) \
                    or key in shard.exact \
                    or (tomb and tomb[1] > now and tomb[0] != owner):
                return False
            shard.exact[key] = owner
            shard.bloom.add(key)
            shard.reservations.pop(key, None)
            shard.tombstones.pop(key, None)
            shard.claim_tokens[key] = token_hash
            shard.counters["claims_won"] += 1
            return True

    def release_reservation(self, kind: str, raw: str, token: str) -> bool:
        """Release a hold; True iff this token held it. Bloom bit stays
        (no delete) — future checks cost one exact lookup, stay correct."""
        token_hash = self._token_hash(token)
        key = canonical_key(kind, raw)
        shard = self._shard_for(key)
        with shard.lock:
            res = shard.reservations.get(key)
            if res and hmac.compare_digest(res[0], token_hash):
                # Read the clock before mutating: an implausible
                # clock must fail the call, not delete the hold and
                # then raise.
                now = self._now()
                del shard.reservations[key]
                return res[1] > now  # expired hold: not held
            return False

    # -- deletion with anti-impersonation cooldown -----------------------
    def release_claim(self, kind: str, raw: str, owner: str,
                      cooldown_s: float = 30 * 24 * 3600) -> bool:
        """Delete a claim; name stays tombstoned for cooldown_s so a
        different owner cannot instantly re-register and impersonate.
        The same owner may reclaim during the cooldown."""
        owner = _validate_owner(owner)
        if type(cooldown_s) not in (int, float) \
                or not 0 <= cooldown_s <= 365 * 24 * 3600:
            raise ValueError("cooldown_s out of range")
        key = canonical_key(kind, raw)
        shard = self._shard_for(key)
        with shard.lock:
            if shard.exact.get(key) != owner:
                return False
            # Read the clock before mutating: an implausible clock
            # must fail the call with the claim intact, not delete
            # the claim, skip the tombstone, and then raise (which
            # would hand the name to an impersonator immediately).
            now = self._now() if cooldown_s > 0 else None
            del shard.exact[key]
            shard.claim_tokens.pop(key, None)
            if cooldown_s > 0:
                if key not in shard.tombstones \
                        and len(shard.tombstones) >= self._max_tombstones:
                    # Claim/release cycling must not grow tombstones
                    # without bound. Purge expired first; if still
                    # full, evict the earliest-expiring cooldown
                    # (bounded memory wins, oldest protection ends
                    # early -- documented tradeoff).
                    self._purge_expired(shard, now)
                    while len(shard.tombstones) >= self._max_tombstones \
                            and shard.tombstone_heap:
                        until, victim = heapq.heappop(
                            shard.tombstone_heap)
                        if shard.tombstones.get(victim, (None, None))[1] \
                                == until:
                            del shard.tombstones[victim]
                until = self._expiry(now, cooldown_s)
                shard.tombstones[key] = (owner, until)
                heapq.heappush(shard.tombstone_heap, (until, key))
                if len(shard.tombstone_heap) \
                        > 2 * len(shard.tombstones) + 1024:
                    shard.tombstone_heap = [
                        (u, k) for k, (_, u) in shard.tombstones.items()]
                    heapq.heapify(shard.tombstone_heap)
            return True

    # -- maintenance / observability --------------------------------------
    def purge_expired(self) -> int:
        """Drop expired reservations/tombstones everywhere (memory bound)."""
        now = self._now()
        total = 0
        for shard in self._shards:
            with shard.lock:
                total += self._purge_expired(shard, now)
        return total

    def rebuild_blooms(self, new_capacity_per_shard: int) -> None:
        """Rebuild every Bloom filter from exact + live reservations.

        The recovery path for saturation, a lost Bloom tier, or a
        routing-key rotation. Correctness never depended on Bloom, so
        this can run shard-by-shard in production.
        """
        if type(new_capacity_per_shard) is not int \
                or new_capacity_per_shard < 16:
            raise ValueError("new capacity must be an int >= 16")
        m_bits = _bloom_m_bits(new_capacity_per_shard, self._fp_rate)
        if m_bits is None or len(self._shards) * m_bits \
                > _MAX_TOTAL_BLOOM_BITS:
            raise ValueError(
                "total Bloom allocation too large for one process")
        now = self._now()
        for shard in self._shards:
            with shard.lock:
                self._purge_expired(shard, now)
                fresh = BloomFilter(new_capacity_per_shard, self._fp_rate,
                                    key=self._key)
                for key in shard.exact:
                    fresh.add(key)
                for key in shard.reservations:
                    fresh.add(key)
                for key in shard.tombstones:
                    fresh.add(key)
                shard.bloom = fresh

    def saturated_shards(self) -> list[int]:
        out = []
        for i, shard in enumerate(self._shards):
            with shard.lock:
                if shard.bloom.is_saturated:
                    out.append(i)
        return out

    @property
    def total_claimed(self) -> int:
        total = 0
        for shard in self._shards:
            with shard.lock:
                total += len(shard.exact)
        return total

    def stats(self) -> dict[str, int]:
        """Aggregated per-shard counters (snapshot, not hot-path lock)."""
        out = {"bloom_negative": 0, "exact_lookups": 0,
               "claims_won": 0, "claims_lost": 0}
        for shard in self._shards:
            with shard.lock:
                for name in out:
                    out[name] += shard.counters[name]
        return out
