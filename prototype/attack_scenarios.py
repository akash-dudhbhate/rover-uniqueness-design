"""1,000+ distinct attack scenarios for the uniqueness prototype.

A scenario is a distinct combination of actor / input / state /
timing / concurrency / failure mode plus the invariant it must
preserve. Scenarios are generated from a families x dimensions
matrix (below), deduplicated by scenario id, and every scenario
is executed against the real code. This is NOT the seeded
generated unittest suite (test_option1_fuzz_10k.py): changing a
random seed there does not create a new scenario here, and these
scenarios are not counted as unit tests.

Run:  python3 attack_scenarios.py
Exit code is non-zero if any invariant is violated.
"""
import threading
from decimal import Decimal
from fractions import Fraction

from uniqueness import (
    BloomFilter, ShardedUniquenessStore, canonical_key,
    is_reserved_username, normalize_email, normalize_username,
)

TOKEN = "scenario-token-0123456789"
OTHER_TOKEN = "other-scenario-token-9876"
WRONG = "wrong-scenario-token-0000"
NAME = "scenarioname"

SCENARIOS = []  # (scenario_id tuple, callable -> bool)


def scenario(family, *dims):
    def deco(fn):
        SCENARIOS.append(((family,) + dims, fn))
        return fn
    return deco


def store(**kw):
    kw.setdefault("num_shards", 1)
    kw.setdefault("bloom_capacity_per_shard", 64)
    kw.setdefault("vnodes_per_shard", 4)
    return ShardedUniquenessStore(**kw)


def fullwidth(s):
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c
                   for c in s)


# ----------------------------------------------------------------------
# Family 1: reserved impersonation. Dimension A: base category/word.
# Dimension B: obfuscation/position transform. Invariant: reserved.
# ----------------------------------------------------------------------
RESERVED_BASES = [
    "admin", "support", "helpdesk", "rover", "official", "verified",
    "moderator", "security", "billing", "sysadmin", "superuser",
    "postmaster", "webmaster", "noreply", "donotreply",
    "mailerdaemon", "signin", "password", "verify", "moderation",
    "safety", "owner", "staff", "root", "system", "abuse",
    "contact", "login", "account", "profile",
]
_LEET_SWAP = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"}


def _leet_first(word):
    for i, ch in enumerate(word):
        if ch in _LEET_SWAP:
            return word[:i] + _LEET_SWAP[ch] + word[i + 1:]
    return word


RESERVED_TRANSFORMS = {
    "exact": lambda w: w,
    "dotted": lambda w: ".".join(w),
    "segment-left": lambda w: f"x-{w}",
    "segment-right": lambda w: f"{w}-x",
    "digit-suffix": lambda w: f"{w}123",
    "digit-prefix": lambda w: f"123{w}",
    "fused-team": lambda w: f"{w}team",
    "fused-real": lambda w: f"real{w}",
    "leet-first": _leet_first,
    "doubled-first": lambda w: w[0] + w,
    "split-mid": lambda w: w[:len(w) // 2] + "-" + w[len(w) // 2:],
    "fullwidth": fullwidth,
}
for _base in RESERVED_BASES:
    for _tname, _tfn in RESERVED_TRANSFORMS.items():
        def _make(base=_base, tfn=_tfn):
            def run():
                raw = tfn(base)
                return is_reserved_username(normalize_username(raw))
            return run
        scenario("reserved-impersonation", _base, _tname)(_make())

# ----------------------------------------------------------------------
# Family 2: generic names must stay claimable (overblocking check).
# Dimension A: generic word. Dimension B: affix shape.
# ----------------------------------------------------------------------
GENERIC_WORDS = [
    "akash", "badminton", "supportive", "bing", "modes", "setting",
    "headline", "mastermind", "leadership", "subway", "groupchat",
    "careteam", "database", "networking", "author", "signing",
    "daemon", "trust", "zebra", "modest", "modern", "model",
    "club", "clear", "anna", "gilling", "teamwork", "website",
    "helpful", "accountant", "information", "roverfan",
]
GENERIC_AFFIXES = {
    "exact": lambda w: w,
    "digit-suffix": lambda w: f"{w}123",
    "dash-digit": lambda w: f"{w}-123",
    "segment-left": lambda w: f"x-{w}",
    "segment-right": lambda w: f"{w}-x",
    "fan-suffix": lambda w: f"{w}fan",
    "my-prefix": lambda w: f"my{w}",
    "club-suffix": lambda w: f"{w}club",
}
for _word in GENERIC_WORDS:
    for _aname, _afn in GENERIC_AFFIXES.items():
        def _make(word=_word, afn=_afn):
            def run():
                return not is_reserved_username(
                    normalize_username(afn(word)))
            return run
        scenario("generic-claimable", _word, _aname)(_make())

# ----------------------------------------------------------------------
# Family 3: state machine. Dimension A: initial state (actor/token
# relation + timing). Dimension B: operation. Invariant: exact
# expected outcome from the specification table.
# ----------------------------------------------------------------------
def _setup_state(state):
    now = [1000.0]
    s = store(clock=lambda: now[0])
    if state == "free":
        pass
    elif state == "claimed-me":
        s.claim("username", NAME, "me")
    elif state == "claimed-other":
        s.claim("username", NAME, "other")
    elif state == "reserved-mine":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
    elif state == "reserved-other":
        s.reserve("username", NAME, OTHER_TOKEN, ttl_s=600)
    elif state == "tombstone-me":
        s.claim("username", NAME, "me")
        s.release_claim("username", NAME, "me", cooldown_s=3600)
    elif state == "tombstone-other":
        s.claim("username", NAME, "other")
        s.release_claim("username", NAME, "other", cooldown_s=3600)
    elif state == "expired-reservation":
        s.reserve("username", NAME, TOKEN, ttl_s=60)
        now[0] += 61
    elif state == "expired-tombstone":
        s.claim("username", NAME, "other")
        s.release_claim("username", NAME, "other", cooldown_s=60)
        now[0] += 61
    return s


STATE_OPS = {
    "claim-me": lambda s: s.claim("username", NAME, "me"),
    "claim-other": lambda s: s.claim("username", NAME, "other"),
    "claim-me-my-token": lambda s: s.claim(
        "username", NAME, "me", reservation_token=TOKEN),
    "claim-me-wrong-token": lambda s: s.claim(
        "username", NAME, "me", reservation_token=WRONG),
    "reserve-my-token": lambda s: s.reserve(
        "username", NAME, TOKEN, ttl_s=600),
    "reserve-wrong-token": lambda s: s.reserve(
        "username", NAME, WRONG, ttl_s=600),
    "confirm-me-my-token": lambda s: s.confirm_reservation(
        "username", NAME, TOKEN, "me"),
    "confirm-other-my-token": lambda s: s.confirm_reservation(
        "username", NAME, TOKEN, "other"),
    "confirm-me-wrong-token": lambda s: s.confirm_reservation(
        "username", NAME, WRONG, "me"),
    "release-res-my-token": lambda s: s.release_reservation(
        "username", NAME, TOKEN),
    "release-res-wrong-token": lambda s: s.release_reservation(
        "username", NAME, WRONG),
    "release-claim-me": lambda s: s.release_claim(
        "username", NAME, "me", cooldown_s=3600),
    "release-claim-other": lambda s: s.release_claim(
        "username", NAME, "other", cooldown_s=3600),
    "check-available": lambda s: s.check_available("username", NAME),
    "public-check": lambda s: s.public_check("username", NAME),
}
# Expected outcome per (state, op); public-check is a string.
_F, _T = False, True
STATE_TABLE = {
    "free": [_T, _T, _T, _T, _T, _T, _F, _F, _F, _F, _F, _F, _F, _T,
             "available"],
    "claimed-me": [_T, _F, _F, _F, _F, _F, _F, _F, _F, _F, _F, _T, _F,
                   _F, "taken"],
    "claimed-other": [_F, _T, _F, _F, _F, _F, _F, _F, _F, _F, _F, _F,
                      _T, _F, "taken"],
    "reserved-mine": [_F, _F, _T, _F, _T, _F, _T, _T, _F, _T, _F, _F,
                      _F, _F, "taken"],
    "reserved-other": [_F, _F, _F, _F, _F, _F, _F, _F, _F, _F, _F, _F,
                       _F, _F, "taken"],
    "tombstone-me": [_T, _F, _T, _T, _F, _F, _F, _F, _F, _F, _F, _F,
                     _F, _F, "taken"],
    "tombstone-other": [_F, _T, _F, _F, _F, _F, _F, _F, _F, _F, _F, _F,
                        _F, _F, "taken"],
    "expired-reservation": [_T, _T, _T, _T, _T, _T, _F, _F, _F, _F,
                            _F, _F, _F, _T, "available"],
    "expired-tombstone": [_T, _T, _T, _T, _T, _T, _F, _F, _F, _F, _F,
                          _F, _F, _T, "available"],
}
for _state, _expected_row in STATE_TABLE.items():
    for (_op_name, _op), _expected in zip(
            STATE_OPS.items(), _expected_row):
        def _make(state=_state, op=_op, expected=_expected):
            def run():
                return op(_setup_state(state)) == expected
            return run
        scenario("state-machine", _state, _op_name)(_make())

# ----------------------------------------------------------------------
# Family 4: numeric bounds. Dimension A: parameter. Dimension B:
# value class. Invariant: accept exactly the in-range exact types.
# ----------------------------------------------------------------------
class _FloatLie(float):
    def __le__(self, other):
        return True

    def __ge__(self, other):
        return True

    __lt__ = __le__
    __gt__ = __ge__


class _IntLie(int):
    def __le__(self, other):
        return True

    def __ge__(self, other):
        return True

    __lt__ = __le__
    __gt__ = __ge__


def _num_param(name, value):
    if name == "ttl":
        return store().reserve("username", NAME, TOKEN, ttl_s=value)
    if name == "cooldown":
        s = store()
        s.claim("username", NAME, "me")
        return s.release_claim("username", NAME, "me",
                               cooldown_s=value)
    if name == "bloom-capacity":
        return BloomFilter(value, 0.01).capacity
    if name == "fp-rate":
        return BloomFilter(64, value).fp_rate
    if name == "num-shards":
        return len(store(num_shards=value,
                         max_reservations_per_shard=1,
                         max_tombstones_per_shard=1)._shards)
    if name == "vnodes":
        return len(store(vnodes_per_shard=value)._ring_points)
    if name == "max-reservations":
        return store(max_reservations_per_shard=value) \
            ._max_reservations
    if name == "max-tombstones":
        return store(max_tombstones_per_shard=value)._max_tombstones
    if name == "max-ttl":
        return store(max_reservation_ttl_s=value)._max_ttl
    if name == "rebuild-capacity":
        s = store()
        s.rebuild_blooms(value)
        return s._shards[0].bloom.capacity
    raise AssertionError(name)


# value class -> (value per parameter is derived below, accepted?)
_NUM_SPECS = {
    # param: (valid-mid, low-edge, high-valid, below, above, lie)
    "ttl": (60, 1e-320, 3600, 0, 3601, _FloatLie(10 ** 9)),
    "cooldown": (60, 0, 365 * 86400, -1, 365 * 86400 + 1,
                 _FloatLie(10 ** 10)),
    "bloom-capacity": (64, 16, 1_000_000, 15, 100_000_001,
                       _IntLie(10 ** 9)),
    "fp-rate": (0.01, 1e-6, 0.25, 1e-7, 0.26, _FloatLie(0.9)),
    "num-shards": (4, 1, 256, 0, 4097, _IntLie(5000)),
    "vnodes": (16, 1, 1024, 0, 1025, _IntLie(5000)),
    "max-reservations": (10, 1, 1_000_000, 0, 1_000_001,
                         _IntLie(10 ** 7)),
    "max-tombstones": (10, 1, 1_000_000, 0, 1_000_001,
                       _IntLie(10 ** 7)),
    "max-ttl": (3600, 1, 86400, 0, 86401, _FloatLie(10 ** 9)),
    "rebuild-capacity": (128, 16, 100_000, 15, 10 ** 9,
                         _IntLie(10 ** 9)),
}
_NUM_CLASSES = [
    ("valid-mid", 0, True), ("low-edge", 1, True),
    ("high-valid", 2, True), ("below-range", 3, False),
    ("above-range", 4, False), ("subclass-lie", 5, False),
]
for _param, _spec in _NUM_SPECS.items():
    for _cls, _idx, _accepted in _NUM_CLASSES:
        def _make(param=_param, value=_spec[_idx],
                  accepted=_accepted):
            def run():
                try:
                    _num_param(param, value)
                    return accepted
                except ValueError:
                    return not accepted
            return run
        scenario("numeric-bounds", _param, _cls)(_make())
    for _cls, _value in [("nan", float("nan")), ("inf", float("inf")),
                         ("neg-inf", float("-inf")), ("bool", True),
                         ("decimal", Decimal(60)),
                         ("fraction", Fraction(60)),
                         ("string", "60"), ("none", None),
                         ("huge-int", 10 ** 400)]:
        # max_tombstones=None is the documented auto-scale default,
        # not a rejection case.
        _accepted = _param == "max-tombstones" and _cls == "none"

        def _make(param=_param, value=_value, accepted=_accepted):
            def run():
                try:
                    _num_param(param, value)
                    return accepted
                except ValueError:
                    return not accepted
            return run
        scenario("numeric-bounds", _param, _cls)(_make())

# ----------------------------------------------------------------------
# Family 5: email canonicalisation. Dimension A: local-part shape.
# Dimension B: domain spelling. Invariant: spellings of one mailbox
# collide; dotted/plus locals are distinct mailboxes (policy).
# ----------------------------------------------------------------------
_EMAIL_LOCALS = {
    "plain": ("alice", "alice", True),
    "upper": ("ALICE", "alice", True),
    "fullwidth": (fullwidth("alice"), "alice", True),
    "dotted": ("al.ice", "al.ice", False),
    "plus-tag": ("alice+tag", "alice+tag", False),
    "ligature": ("ﬀalice", "ffalice", False),
}
_EMAIL_DOMAINS = {
    "ascii": ("example.com", "example.com"),
    "upper": ("EXAMPLE.COM", "example.com"),
    "idn-unicode": ("münchen.de", "xn--mnchen-3ya.de"),
    "idn-punycode": ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
    "idn-upper": ("MÜNCHEN.DE", "xn--mnchen-3ya.de"),
    "ideographic-dot": ("example。com", "example.com"),
    "fullwidth": (fullwidth("example.com"), "example.com"),
    "punycode-tld": ("example.xn--p1ai", "example.xn--p1ai"),
    "unicode-tld": ("example.рф", "example.xn--p1ai"),
}
for _lname, (_local, _canon_local, _same) in _EMAIL_LOCALS.items():
    for _dname, (_domain, _canon_domain) in _EMAIL_DOMAINS.items():
        def _make(local=_local, domain=_domain,
                  expected=f"{_canon_local}@{_canon_domain}"):
            def run():
                return normalize_email(
                    f"{local}@{domain}") == expected
            return run
        scenario("email-canonical", _lname, _dname)(_make())

# Family 6: invalid email shapes. Local shape x domain shape.
# Invariant: ValueError, never a crash or a silent accept.
_BAD_LOCALS = {
    "empty": "", "leading-dot": ".alice", "trailing-dot": "alice.",
    "double-dot": "al..ice", "space": "al ice", "tab": "al\tice",
    "newline": "al\nice", "quote": 'al"ice', "paren": "al(ice",
    "angle": "al<ice", "bracket": "al[ice", "backslash": "al\\ice",
}
_BAD_DOMAINS = {
    "empty": "", "no-dot": "example", "leading-hyphen": "-bad.com",
    "trailing-hyphen-label": "bad-.com", "double-dot": "bad..com",
    "leading-dot": ".bad.com", "trailing-dot": "bad.com.",
    "underscore": "bad_domain.com", "space": "bad domain.com",
    "one-char-tld": "example.c", "numeric-tld": "example.123",
    "fake-punycode": "xn--a.com",
}
for _lname, _local in _BAD_LOCALS.items():
    for _dname, _domain in _BAD_DOMAINS.items():
        def _make(local=_local, domain=_domain):
            def run():
                try:
                    normalize_email(f"{local}@{domain}")
                    return False
                except ValueError:
                    return True
            return run
        scenario("email-invalid", _lname, _dname)(_make())

# ----------------------------------------------------------------------
# Family 7: type confusion. Dimension A: field. Dimension B: lie.
# Invariant: lying subclass never bypasses a bound or an identity
# check; benign subclasses behave as their plain value.
# ----------------------------------------------------------------------
class _EqTrue(str):
    def __eq__(self, other):
        return True

    def __hash__(self):
        return hash("alice")


class _LenSmall(str):
    def __len__(self):
        return 3


class _LenBig(str):
    def __len__(self):
        return 100


class _BenignStr(str):
    pass


class _BytesLenLie(bytes):
    def __len__(self):
        return 20


def _type_field(field, lie):
    """True iff the invariant for field+lie holds."""
    if field == "owner":
        s = store()
        if lie == "eq-true":
            s.claim("username", NAME, _EqTrue("alice"))
            return not s.claim("username", NAME, "bob") and \
                not s.release_claim("username", NAME, "bob",
                                    cooldown_s=0)
        if lie == "len-small-actual-huge":
            try:
                s.claim("username", NAME, _LenSmall("x" * 5000))
                return False
            except ValueError:
                return True
        if lie == "len-big-actual-empty":
            try:
                s.claim("username", NAME, _LenBig(""))
                return False
            except ValueError:
                return True
        if lie == "benign":
            return s.claim("username", NAME, _BenignStr("alice")) \
                and s.claim("username", NAME, "alice")
    if field == "token":
        s = store()
        if lie == "eq-true":
            s.reserve("username", NAME, _EqTrue(TOKEN), ttl_s=600)
            return not s.confirm_reservation(
                "username", NAME, WRONG, "me")
        if lie == "len-small-actual-huge":
            try:
                s.reserve("username", NAME, _LenSmall("t" * 5000))
                return False
            except ValueError:
                return True
        if lie == "len-big-actual-short":
            try:
                s.reserve("username", NAME, _LenBig("abc"))
                return False
            except ValueError:
                return True
        if lie == "benign":
            return s.reserve("username", NAME, _BenignStr(TOKEN),
                             ttl_s=600)
    if field == "kind":
        if lie == "eq-true":
            # Must not reroute an email check into username space.
            return canonical_key(_EqTrue("email"),
                                 "alice@example.com") \
                == "e:alice@example.com"
        if lie == "benign":
            return canonical_key(_BenignStr("username"), "alice") \
                == "u:alice"
        if lie in ("len-small-actual-huge", "len-big-actual-empty"):
            try:
                canonical_key(_LenSmall("username") if lie.startswith(
                    "len-small") else _LenBig(""), "alice")
                return lie.startswith("len-small")
            except ValueError:
                return lie.startswith("len-big")
    if field == "username-raw":
        if lie == "len-small-actual-huge":
            try:
                normalize_username(_LenSmall("a" * 5000))
                return False
            except ValueError:
                return True
        if lie == "benign":
            return normalize_username(_BenignStr("Alice")) == "alice"
        if lie == "eq-true":
            return normalize_username(_EqTrue("alice")) == "alice"
        if lie == "len-big-actual-empty":
            try:
                normalize_username(_LenBig(""))
                return False
            except ValueError:
                return True
    if field == "email-raw":
        if lie == "len-small-actual-huge":
            try:
                normalize_email(_LenSmall("a" * 5000 + "@x.com"))
                return False
            except ValueError:
                return True
        if lie == "benign":
            return normalize_email(
                _BenignStr("Alice@Example.com")) \
                == "alice@example.com"
        if lie == "eq-true":
            return normalize_email(_EqTrue("alice@example.com")) \
                == "alice@example.com"
        if lie == "len-big-actual-empty":
            try:
                normalize_email(_LenBig(""))
                return False
            except ValueError:
                return True
    if field == "routing-key":
        if lie == "len-big-actual-short":
            try:
                store(routing_key=_BytesLenLie(b"k" * 4))
                return False
            except ValueError:
                return True
        if lie == "len-small-actual-huge":
            try:
                store(routing_key=_BytesLenLie(b"k" * 200))
                return False
            except ValueError:
                return True
        if lie == "benign":
            return store(
                routing_key=_BytesLenLie(b"k" * 32)).claim(
                    "username", NAME, "me")
        if lie == "eq-true":
            return store(routing_key=b"k" * 32).claim(
                "username", NAME, "me")
    if field == "bloom-key":
        if lie in ("len-small-actual-huge", "len-big-actual-empty"):
            try:
                BloomFilter(64, key=_BytesLenLie(b"k" * 200))
                return False
            except ValueError:
                return True
        if lie == "benign":
            b = BloomFilter(64, key=_BytesLenLie(b"k" * 32))
            b.add("u:alice")
            return "u:alice" in b
        if lie == "eq-true":
            b = BloomFilter(64, key=b"k" * 32)
            b.add("u:alice")
            return "u:alice" in b
    if field == "bloom-item":
        b = BloomFilter(64)
        if lie == "len-small-actual-huge":
            try:
                b.add(_LenSmall("x" * 5000))
                return False
            except ValueError:
                return True
        if lie == "benign":
            b.add(_BenignStr("u:alice"))
            return "u:alice" in b
        if lie == "eq-true":
            b.add(_EqTrue("u:alice"))
            return "u:alice" in b
        if lie == "len-big-actual-empty":
            b.add(_LenBig(""))
            return "" in b
    if field == "clock-return":
        values = {"eq-true": _EqTrue("1000"), "benign": 1000,
                  "len-small-actual-huge": 10 ** 400,
                  "len-big-actual-empty": None}
        s = store(clock=lambda: values[lie])
        try:
            ok = s.reserve("username", NAME, TOKEN, ttl_s=60)
            return lie == "benign" and ok
        except RuntimeError:
            return lie != "benign"
    raise AssertionError((field, lie))


for _field in ["owner", "token", "kind", "username-raw", "email-raw",
               "routing-key", "bloom-key", "bloom-item",
               "clock-return"]:
    for _lie in ["eq-true", "len-small-actual-huge",
                 "len-big-actual-empty", "benign"]:
        # Normalise lie names that differ per field in _type_field.
        _lie_key = _lie
        if _field == "token" and _lie == "len-big-actual-empty":
            _lie_key = "len-big-actual-short"
        if _field == "routing-key" and _lie == "len-big-actual-empty":
            _lie_key = "len-big-actual-short"
        def _make(field=_field, lie=_lie_key):
            def run():
                return _type_field(field, lie)
            return run
        scenario("type-confusion", _field, _lie)(_make())

# ----------------------------------------------------------------------
# Family 8: clock / failure modes. Dimension A: clock behaviour.
# Dimension B: operation. Invariant: settled answers survive a
# broken clock; expiry-dependent ops fail without partial mutation;
# backwards/forwards clocks never break exactly-one or shorten a
# live hold on refresh.
# ----------------------------------------------------------------------
_CLOCK_BEHAVIOURS = {
    "normal": lambda now: now[0],
    "back-small": lambda now: now[0] - 10,
    "back-large": lambda now: now[0] - 100000,
    "forward-past-expiry": lambda now: now[0] + 100000,
    "frozen": lambda now: 1000.0,
    "nan": lambda now: float("nan"),
    "inf": lambda now: float("inf"),
    "huge": lambda now: 10 ** 400,
    "raising": None,  # special-cased
    "wrong-type": lambda now: "1000",
    "bool": lambda now: True,
}
_BROKEN_CLOCKS = {"nan", "inf", "huge", "raising", "wrong-type",
                  "bool"}


def _clock_op(op, s):
    if op == "reserve-new":
        return s.reserve("username", "newname", TOKEN, ttl_s=600)
    if op == "refresh":
        return s.reserve("username", "heldname", TOKEN, ttl_s=600)
    if op == "confirm":
        return s.confirm_reservation("username", "heldname", TOKEN,
                                     "me")
    if op == "claim-free":
        return s.claim("username", "newname", "me")
    if op == "claim-idempotent":
        return s.claim("username", "takenname", "me")
    if op == "claim-other":
        return s.claim("username", "takenname", "other")
    if op == "check-taken":
        return s.check_available("username", "takenname")
    if op == "check-held":
        return s.check_available("username", "heldname")
    if op == "release-claim":
        return s.release_claim("username", "takenname", "me",
                               cooldown_s=3600)
    if op == "release-res":
        return s.release_reservation("username", "heldname", TOKEN)
    if op == "purge":
        return s.purge_expired()
    if op == "rebuild":
        s.rebuild_blooms(128)
        return True
    raise AssertionError(op)


_CLOCK_OPS = ["reserve-new", "refresh", "confirm", "claim-free",
              "claim-idempotent", "claim-other", "check-taken",
              "check-held", "release-claim", "release-res", "purge",
              "rebuild"]
_SETTLED_OPS = {"claim-idempotent": True, "claim-other": False,
                "check-taken": False}
for _behaviour, _fn in _CLOCK_BEHAVIOURS.items():
    for _op in _CLOCK_OPS:
        def _make(behaviour=_behaviour, fn=_fn, op=_op):
            def run():
                now = [1000.0]
                s = store(clock=lambda: now[0])
                s.claim("username", "takenname", "me")
                s.reserve("username", "heldname", TOKEN, ttl_s=600)
                if behaviour == "raising":
                    def boom():
                        raise RuntimeError("boom")
                    s._clock = boom
                else:
                    s._clock = lambda: fn(now)
                try:
                    result = _clock_op(op, s)
                except RuntimeError:
                    # Only broken clocks may raise, and only for
                    # expiry-dependent operations; state intact.
                    if behaviour not in _BROKEN_CLOCKS:
                        return False
                    if op in _SETTLED_OPS:
                        return False
                    s._clock = lambda: now[0]
                    return s.total_claimed == 1 and not \
                        s.check_available("username", "heldname")
                if behaviour in _BROKEN_CLOCKS:
                    # Settled ops answer; the rest must have raised.
                    return op in _SETTLED_OPS and \
                        result == _SETTLED_OPS[op]
                # Working (if shifted) clock: no exception, and the
                # taken claim is never lost to another owner.
                s._clock = lambda: now[0]
                owners = [sh.exact.get("u:takenname")
                          for sh in s._shards
                          if "u:takenname" in sh.exact]
                return all(o == "me" for o in owners)
            return run
        scenario("clock-failure", _behaviour, _op)(_make())

# ----------------------------------------------------------------------
# Family 9: concurrency. Dimension: racing operation pair + actor
# relation. Invariant: no deadlock/exception, at most one owner,
# never claim + live reservation together.
# ----------------------------------------------------------------------
def _race(fns):
    s = store(num_shards=4)
    # Pre-state for confirm/release races.
    s.reserve("username", NAME, TOKEN, ttl_s=600)
    barrier = threading.Barrier(len(fns))
    out = []

    def run(fn):
        barrier.wait()
        try:
            out.append(fn(s))
        except Exception as exc:  # asserted by caller
            out.append(type(exc).__name__)

    threads = [threading.Thread(target=run, args=(f,)) for f in fns]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    if any(t.is_alive() for t in threads):
        return False
    if any(isinstance(x, str) and x not in
           ("taken", "available", "generic", "invalid") for x in out):
        return False
    owners = [sh.exact[canonical_key("username", NAME)]
              for sh in s._shards
              if canonical_key("username", NAME) in sh.exact]
    held = [sh for sh in s._shards
            if canonical_key("username", NAME) in sh.reservations]
    return len(owners) <= 1 and not (owners and held)


_RACES = {
    "claim-vs-claim-diff": [
        lambda s: s.claim("username", "racename", "o1"),
        lambda s: s.claim("username", "racename", "o2")],
    "claim-vs-claim-same": [
        lambda s: s.claim("username", "racename", "o1"),
        lambda s: s.claim("username", "racename", "o1")],
    "claim-vs-reserve": [
        lambda s: s.claim("username", "racename", "o1"),
        lambda s: s.reserve("username", "racename", TOKEN)],
    "reserve-vs-reserve-diff-token": [
        lambda s: s.reserve("username", "racename", TOKEN),
        lambda s: s.reserve("username", "racename", OTHER_TOKEN)],
    "reserve-vs-reserve-same-token": [
        lambda s: s.reserve("username", "racename", TOKEN),
        lambda s: s.reserve("username", "racename", TOKEN)],
    "confirm-vs-claim-other": [
        lambda s: s.confirm_reservation("username", NAME, TOKEN,
                                        "o1"),
        lambda s: s.claim("username", NAME, "o2")],
    "confirm-vs-confirm-diff-owner": [
        lambda s: s.confirm_reservation("username", NAME, TOKEN,
                                        "o1"),
        lambda s: s.confirm_reservation("username", NAME, TOKEN,
                                        "o2")],
    "confirm-vs-confirm-same-owner": [
        lambda s: s.confirm_reservation("username", NAME, TOKEN,
                                        "o1"),
        lambda s: s.confirm_reservation("username", NAME, TOKEN,
                                        "o1")],
    "release-res-vs-confirm": [
        lambda s: s.release_reservation("username", NAME, TOKEN),
        lambda s: s.confirm_reservation("username", NAME, TOKEN,
                                        "o1")],
    "release-res-vs-reserve-diff": [
        lambda s: s.release_reservation("username", NAME, TOKEN),
        lambda s: s.reserve("username", NAME, OTHER_TOKEN)],
    "check-vs-claim": [
        lambda s: s.check_available("username", "racename"),
        lambda s: s.claim("username", "racename", "o1")],
    "public-vs-claim": [
        lambda s: s.public_check("username", "racename"),
        lambda s: s.claim("username", "racename", "o1")],
    "purge-vs-reserve": [
        lambda s: s.purge_expired(),
        lambda s: s.reserve("username", "racename", TOKEN)],
    "rebuild-vs-claim": [
        lambda s: s.rebuild_blooms(256) or True,
        lambda s: s.claim("username", "racename", "o1")],
    "stats-vs-claim": [
        lambda s: bool(s.stats()),
        lambda s: s.claim("username", "racename", "o1")],
    "claim-token-vs-claim-plain": [
        lambda s: s.claim("username", NAME, "o1",
                          reservation_token=TOKEN),
        lambda s: s.claim("username", NAME, "o2")],
    "many-claim-one-name": [
        (lambda s, i=i: s.claim("username", "racename", f"o{i}"))
        for i in range(16)],
    "many-reserve-one-name": [
        (lambda s, i=i: s.reserve(
            "username", "racename", f"token-{i:016d}"))
        for i in range(16)],
}
for _race_name, _fns in _RACES.items():
    def _make(fns=_fns):
        return lambda: _race(fns)
    scenario("concurrency", _race_name)(_make())

# Release-vs-claim needs a claimed pre-state, separate scenarios.
for _actor in ["same-owner", "other-owner"]:
    def _make(actor=_actor):
        def run():
            s = store()
            s.claim("username", NAME, "me")
            barrier = threading.Barrier(2)
            out = {}

            def rel():
                barrier.wait()
                out["rel"] = s.release_claim(
                    "username", NAME, "me", cooldown_s=3600)

            def claim():
                barrier.wait()
                out["claim"] = s.claim(
                    "username", NAME,
                    "me" if actor == "same-owner" else "other")

            ts = [threading.Thread(target=rel),
                  threading.Thread(target=claim)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(timeout=10)
            owner = s._shards[0].exact.get(
                canonical_key("username", NAME))
            if actor == "other-owner":
                # Cooldown tombstone or still-claimed: other never
                # wins this race.
                return not out.get("claim") and owner in (None, "me")
            return owner in (None, "me")
        return run
    scenario("concurrency", "release-vs-claim", _actor)(_make())

# ----------------------------------------------------------------------
# Family 10: idempotency / replay sequences. Dimension: sequence
# shape + actor/token relation. Invariant per sequence.
# ----------------------------------------------------------------------
def _replay(name):
    now = [1000.0]
    s = store(clock=lambda: now[0])
    if name == "claim-retry-same":
        return s.claim("username", NAME, "me") and \
            s.claim("username", NAME, "me")
    if name == "claim-retry-other":
        return s.claim("username", NAME, "me") and \
            not s.claim("username", NAME, "other")
    if name == "confirm-retry-same-token":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        return s.confirm_reservation("username", NAME, TOKEN, "me") \
            and s.confirm_reservation("username", NAME, TOKEN, "me")
    if name == "confirm-retry-wrong-token":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        s.confirm_reservation("username", NAME, TOKEN, "me")
        return not s.confirm_reservation(
            "username", NAME, WRONG, "me")
    if name == "confirm-replay-after-release-reclaim-other":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        s.confirm_reservation("username", NAME, TOKEN, "me")
        s.release_claim("username", NAME, "me", cooldown_s=0)
        s.claim("username", NAME, "other")
        return not s.confirm_reservation(
            "username", NAME, TOKEN, "me")
    if name == "claim-token-replay-after-release":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        s.claim("username", NAME, "me", reservation_token=TOKEN)
        s.release_claim("username", NAME, "me", cooldown_s=0)
        s.claim("username", NAME, "other")
        return not s.claim("username", NAME, "me",
                           reservation_token=TOKEN)
    if name == "double-release-claim":
        s.claim("username", NAME, "me")
        return s.release_claim("username", NAME, "me",
                               cooldown_s=3600) and \
            not s.release_claim("username", NAME, "me",
                                cooldown_s=3600) and \
            not s.claim("username", NAME, "other")
    if name == "double-release-reservation":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        return s.release_reservation("username", NAME, TOKEN) and \
            not s.release_reservation("username", NAME, TOKEN)
    if name == "token-reuse-two-names":
        return s.reserve("username", "nameaaa", TOKEN) and \
            s.reserve("username", "namebbb", TOKEN) and \
            s.confirm_reservation("username", "nameaaa", TOKEN,
                                  "me") and \
            s.confirm_reservation("username", "namebbb", TOKEN,
                                  "other")
    if name == "refresh-budget-exhausted":
        s2 = store(clock=lambda: now[0], max_reservation_ttl_s=100)
        s2.reserve("username", NAME, TOKEN, ttl_s=100)
        now[0] = 1099.0
        s2.reserve("username", NAME, TOKEN, ttl_s=100)
        now[0] = 1101.0
        return s2.check_available("username", NAME)
    if name == "reserve-after-confirm":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        s.confirm_reservation("username", NAME, TOKEN, "me")
        return not s.reserve("username", NAME, TOKEN, ttl_s=600)
    if name == "release-res-after-confirm":
        s.reserve("username", NAME, TOKEN, ttl_s=600)
        s.confirm_reservation("username", NAME, TOKEN, "me")
        return not s.release_reservation("username", NAME, TOKEN) \
            and not s.claim("username", NAME, "other")
    if name == "claim-after-tombstone-expiry":
        s.claim("username", NAME, "me")
        s.release_claim("username", NAME, "me", cooldown_s=60)
        now[0] += 61
        return s.claim("username", NAME, "other")
    if name == "reserve-during-tombstone":
        s.claim("username", NAME, "me")
        s.release_claim("username", NAME, "me", cooldown_s=3600)
        return not s.reserve("username", NAME, TOKEN) and \
            s.claim("username", NAME, "me")
    if name == "expired-token-claim-retry":
        s.reserve("username", NAME, TOKEN, ttl_s=60)
        now[0] += 61
        return s.claim("username", NAME, "me",
                       reservation_token=TOKEN) and \
            s.claim("username", NAME, "me",
                    reservation_token=TOKEN)
    if name == "plain-claim-then-token-added":
        s.claim("username", NAME, "me")
        return not s.claim("username", NAME, "me",
                           reservation_token=TOKEN) and \
            not s.confirm_reservation("username", NAME, TOKEN, "me")
    raise AssertionError(name)


for _seq in ["claim-retry-same", "claim-retry-other",
             "confirm-retry-same-token", "confirm-retry-wrong-token",
             "confirm-replay-after-release-reclaim-other",
             "claim-token-replay-after-release",
             "double-release-claim", "double-release-reservation",
             "token-reuse-two-names", "refresh-budget-exhausted",
             "reserve-after-confirm", "release-res-after-confirm",
             "claim-after-tombstone-expiry",
             "reserve-during-tombstone", "expired-token-claim-retry",
             "plain-claim-then-token-added"]:
    def _make(seq=_seq):
        return lambda: _replay(seq)
    scenario("idempotency-replay", _seq)(_make())

# ----------------------------------------------------------------------
# Family 11: capacity / DoS. Resource x pressure shape.
# ----------------------------------------------------------------------
def _capacity(name):
    now = [1000.0]
    if name == "reservation-cap":
        s = store(clock=lambda: now[0], max_reservations_per_shard=3)
        return all(s.reserve("username", f"name{i}", TOKEN)
                   for i in range(3)) and \
            not s.reserve("username", "name3", TOKEN)
    if name == "reservation-cap-refresh":
        s = store(clock=lambda: now[0], max_reservations_per_shard=1)
        return s.reserve("username", NAME, TOKEN) and \
            s.reserve("username", NAME, TOKEN)
    if name == "reservation-cap-expiry-frees":
        s = store(clock=lambda: now[0], max_reservations_per_shard=1)
        s.reserve("username", NAME, TOKEN, ttl_s=60)
        now[0] += 61
        return s.reserve("username", "othername", TOKEN)
    if name == "tombstone-cap":
        s = store(max_tombstones_per_shard=5)
        for i in range(50):
            s.claim("username", f"user{i}", f"o{i}")
            s.release_claim("username", f"user{i}", f"o{i}",
                            cooldown_s=86400)
        return len(s._shards[0].tombstones) <= 5 and \
            not s.claim("username", "user49", "attacker")
    if name == "heap-refresh-bounded":
        s = store(clock=lambda: now[0])
        s.reserve("username", NAME, TOKEN, ttl_s=3600)
        for _ in range(5000):
            s.reserve("username", NAME, TOKEN, ttl_s=3600)
        return len(s._shards[0].reservation_heap) <= \
            2 * len(s._shards[0].reservations) + 1024
    if name == "heap-release-cycle-bounded":
        s = store(clock=lambda: now[0])
        for _ in range(5000):
            s.claim("username", NAME, "me")
            s.release_claim("username", NAME, "me", cooldown_s=3600)
        return len(s._shards[0].tombstone_heap) <= \
            2 * len(s._shards[0].tombstones) + 1024
    if name == "constructor-product-bloom":
        try:
            store(num_shards=4096, bloom_capacity_per_shard=100000)
            return False
        except ValueError:
            return True
    if name == "constructor-product-ring":
        try:
            store(num_shards=4096, vnodes_per_shard=1024)
            return False
        except ValueError:
            return True
    if name == "constructor-product-reservations":
        try:
            store(num_shards=4096,
                  max_reservations_per_shard=1000000)
            return False
        except ValueError:
            return True
    if name == "constructor-product-tombstones":
        try:
            store(num_shards=4096, max_tombstones_per_shard=1000000)
            return False
        except ValueError:
            return True
    if name == "bloom-poisoning-correctness":
        s = store(bloom_capacity_per_shard=16, fp_rate=0.25)
        for i in range(200):
            s.reserve("username", f"poison{i}", TOKEN)
            s.release_reservation("username", f"poison{i}", TOKEN)
        return s.claim("username", "realname", "me") and \
            not s.check_available("username", "realname") and \
            s.check_available("username", "freename")
    if name == "oversized-input-cheap-reject":
        for raw in ["a" * 100000, "a" * 65]:
            try:
                normalize_username(raw)
                return False
            except ValueError:
                pass
        return True
    raise AssertionError(name)


for _cap in ["reservation-cap", "reservation-cap-refresh",
             "reservation-cap-expiry-frees", "tombstone-cap",
             "heap-refresh-bounded", "heap-release-cycle-bounded",
             "constructor-product-bloom", "constructor-product-ring",
             "constructor-product-reservations",
             "constructor-product-tombstones",
             "bloom-poisoning-correctness",
             "oversized-input-cheap-reject"]:
    def _make(cap=_cap):
        return lambda: _capacity(cap)
    scenario("capacity-dos", _cap)(_make())

# ----------------------------------------------------------------------
# Family 12: Bloom properties. Capacity x fp-rate x item relation.
# Invariant: no false negatives; duplicate adds do not inflate.
# ----------------------------------------------------------------------
for _cap in [16, 64, 256, 1024]:
    for _fp in [0.001, 0.01, 0.1, 0.25]:
        for _rel in ["added", "duplicate", "saturated", "keyed"]:
            def _make(cap=_cap, fp=_fp, rel=_rel):
                def run():
                    key = b"k" * 32 if rel == "keyed" else b""
                    b = BloomFilter(cap, fp, key=key)
                    items = [f"u:item{i}" for i in range(50)]
                    for it in items:
                        b.add(it)
                    if rel == "duplicate":
                        before = b.count
                        for it in items:
                            b.add(it)
                        return b.count == before and \
                            all(it in b for it in items)
                    if rel == "saturated":
                        for i in range(cap * 2):
                            b.add(f"u:extra{i}")
                        return b.is_saturated and \
                            all(it in b for it in items)
                    return all(it in b for it in items)
                return run
            scenario("bloom", str(_cap), str(_fp), _rel)(_make())

# ----------------------------------------------------------------------
# Family 13: privacy / error hygiene.
# ----------------------------------------------------------------------
for _state in ["email-free", "email-taken", "email-invalid",
               "username-free", "username-taken",
               "username-reserved", "username-invalid"]:
    def _make(state=_state):
        def run():
            s = store()
            s.claim("email", "alice@example.com", "me")
            s.claim("username", "alice", "me")
            answers = {
                "email-free": (s.public_check(
                    "email", "bob@example.com"), "generic"),
                "email-taken": (s.public_check(
                    "email", "alice@example.com"), "generic"),
                "email-invalid": (s.public_check(
                    "email", "not-an-email"), "invalid"),
                "username-free": (s.public_check(
                    "username", "bob"), "available"),
                "username-taken": (s.public_check(
                    "username", "alice"), "taken"),
                "username-reserved": (s.public_check(
                    "username", "admin"), "taken"),
                "username-invalid": (s.public_check(
                    "username", "a!"), "invalid"),
            }
            got, want = answers[state]
            return got == want
        return run
    scenario("privacy-public-check", _state)(_make())

_MARKER = "SECRET-MARKER-12345"
for _op in ["normalize-username", "normalize-email", "claim-owner",
            "reserve-token", "canonical-kind", "bloom-item"]:
    def _make(op=_op):
        def run():
            s = store()
            try:
                if op == "normalize-username":
                    normalize_username(_MARKER + "!")
                elif op == "normalize-email":
                    normalize_email(_MARKER + "@@x")
                elif op == "claim-owner":
                    s.claim("username", NAME, " " + _MARKER)
                elif op == "reserve-token":
                    s.reserve("username", NAME, _MARKER + "\x00")
                elif op == "canonical-kind":
                    canonical_key(_MARKER, "alice")
                else:
                    BloomFilter(64).add(_MARKER * 500)
                return False
            except ValueError as exc:
                return _MARKER not in str(exc)
        return run
    scenario("privacy-error-echo", _op)(_make())

# ----------------------------------------------------------------------
# Family 14: boundary lengths. Field x length class.
# ----------------------------------------------------------------------
_BOUNDARY = [
    ("username", 2, False), ("username", 3, True),
    ("username", 30, True), ("username", 31, False),
    ("owner", 0, False), ("owner", 1, True),
    ("owner", 128, True), ("owner", 129, False),
    ("token", 15, False), ("token", 16, True),
    ("token", 256, True), ("token", 257, False),
    ("email-local", 64, True), ("email-local", 65, False),
    ("domain-label", 63, True), ("domain-label", 64, False),
]
for _field, _length, _ok in _BOUNDARY:
    def _make(field=_field, length=_length, ok=_ok):
        def run():
            s = store()
            try:
                if field == "username":
                    normalize_username("a" * length)
                elif field == "owner":
                    s.claim("username", NAME, "o" * length)
                elif field == "token":
                    s.reserve("username", NAME, "t" * length)
                elif field == "email-local":
                    normalize_email("a" * length + "@example.com")
                else:
                    normalize_email(
                        "a@" + "x" * length + ".com")
                return ok
            except ValueError:
                return not ok
        return run
    scenario("boundary-length", _field, str(_length))(_make())

# ----------------------------------------------------------------------
# Family 15: routing. Spelling variant x keyed/unkeyed.
# Invariant: variants of one identity route to one shard;
# namespaces never share a key.
# ----------------------------------------------------------------------
for _variant in ["ALICE", " alice ", fullwidth("alice"),
                 "Alice", "aLiCe"]:
    for _keyed in ["unkeyed", "keyed"]:
        def _make(variant=_variant, keyed=_keyed):
            def run():
                kw = {"routing_key": b"k" * 32} \
                    if keyed == "keyed" else {}
                s = store(num_shards=16, **kw)
                return s.shard_index_for("username", variant) == \
                    s.shard_index_for("username", "alice")
            return run
        scenario("routing", repr(_variant), _keyed)(_make())
for _name in ["alice", "bob", "carol"]:
    def _make(name=_name):
        def run():
            return canonical_key("username", name) != \
                canonical_key("email", f"{name}@example.com")
        return run
    scenario("routing", "namespace-separation", _name)(_make())

# ----------------------------------------------------------------------
# Family 17: unicode-confusable reserved spellings (round 11).
# Dimension A: reserved base. Dimension B: homoglyph / combining
# / invisible transform. Invariant: reserved check says True and
# username normalisation rejects the spelling.
# ----------------------------------------------------------------------
_CYRILLIC = str.maketrans({
    "a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440",
    "c": "\u0441", "x": "\u0445", "y": "\u0443", "i": "\u0456",
    "s": "\u0455", "h": "\u04bb", "t": "\u0442", "k": "\u043a",
    "m": "\u043c"})
_GREEK = str.maketrans({
    "a": "\u03b1", "e": "\u03b5", "o": "\u03bf", "i": "\u03b9",
    "p": "\u03c1", "t": "\u03c4", "x": "\u03c7", "y": "\u03b3",
    "k": "\u03ba", "v": "\u03bd", "u": "\u03c5", "w": "\u03c9",
    "n": "\u03b7"})
_ACCENTED = {"a": "á", "e": "é", "i": "í", "o": "ó", "u": "ú"}


def _accent_first_vowel(word):
    for i, ch in enumerate(word):
        if ch in _ACCENTED:
            return word[:i] + _ACCENTED[ch] + word[i + 1:]
    return word


_CONFUSABLE_TRANSFORMS = {
    "cyrillic": lambda w: w.translate(_CYRILLIC),
    "greek": lambda w: w.translate(_GREEK),
    "accented-vowel": _accent_first_vowel,
    "combining-acute-first": lambda w: w[0] + "\u0301" + w[1:],
    "combining-acute-last": lambda w: w + "\u0301",
    "zero-width-mid": lambda w: w[:len(w) // 2] + "\u200b"
    + w[len(w) // 2:],
    "variation-selector-end": lambda w: w + "\ufe0f",
    "mongolian-hyphen-mid": lambda w: w[:len(w) // 2] + "\u1806"
    + w[len(w) // 2:],
}
for _base in ["admin", "support", "rover", "official",
              "helpdesk", "security"]:
    for _tname, _tfn in _CONFUSABLE_TRANSFORMS.items():
        def _make(base=_base, tfn=_tfn):
            def run():
                raw = tfn(base)
                if not is_reserved_username(raw):
                    return False
                try:
                    normalize_username(raw)
                except ValueError:
                    return True
                return False
            return run
        scenario("unicode-confusable", _base, _tname)(_make())

# ----------------------------------------------------------------------
# Family 18: invisible IDNA characters in email domains
# (round 11). Dimension A: invisible character. Dimension B:
# position. Invariant: unicode AND punycode spellings rejected.
# ----------------------------------------------------------------------
_INVISIBLE_POSITIONS = {
    "label-internal": lambda ch: f"exam{ch}ple.com",
    "label-start": lambda ch: f"{ch}example.com",
    "domain-trailing": lambda ch: f"example.com{ch}",
    "tld-internal": lambda ch: f"example.c{ch}om",
}
for _cp in (0x034F, 0x1806, 0x180B, 0x180F, 0xFE0F, 0xE0100):
    for _pos, _pfn in _INVISIBLE_POSITIONS.items():
        def _make(cp=_cp, pfn=_pfn):
            def run():
                domain = pfn(chr(cp))
                spellings = [f"a@{domain}"]
                labels = domain.split(".")
                puny_labels = []
                for label in labels:
                    if all(ord(c) < 128 for c in label):
                        puny_labels.append(label)
                    else:
                        puny_labels.append(
                            "xn--" + label.encode("punycode")
                            .decode("ascii"))
                spellings.append("a@" + ".".join(puny_labels))
                for raw in spellings:
                    try:
                        normalize_email(raw)
                    except ValueError:
                        continue
                    return False
                return True
            return run
        scenario("email-invisible", hex(_cp), _pos)(_make())

# ----------------------------------------------------------------------
# Family 19: expiry boundary (round 11). Dimension A: operation.
# Dimension B: clock offset around the exact expiry instant.
# Invariant: exact expected outcome at before / exact / after.
# ----------------------------------------------------------------------
_EXPIRY_OFFSETS = {"before": 9.999, "exact": 10.0, "after": 10.001}
_EXPIRY_EXPECTED = {
    # op: (before, exact, after)
    "check": (False, True, True),
    "claim-other": (False, True, True),
    "confirm": (True, False, False),
    "refresh": (True, True, True),
    "release-reservation": (True, False, False),
    "tombstone-claim-other": (False, True, True),
}


def _expiry_op(op, offset):
    now = [1000.0]
    s = store(clock=lambda: now[0])
    if op == "tombstone-claim-other":
        s.claim("username", NAME, "me")
        s.release_claim("username", NAME, "me", cooldown_s=10)
    else:
        s.reserve("username", NAME, TOKEN, ttl_s=10)
    now[0] = 1000.0 + offset
    if op == "check":
        return s.check_available("username", NAME)
    if op in ("claim-other", "tombstone-claim-other"):
        return s.claim("username", NAME, "other")
    if op == "confirm":
        return s.confirm_reservation("username", NAME, TOKEN, "me")
    if op == "refresh":
        return s.reserve("username", NAME, TOKEN, ttl_s=10) \
            and not s.check_available("username", NAME)
    if op == "release-reservation":
        return s.release_reservation("username", NAME, TOKEN)
    raise AssertionError(op)


for _op, _expected in _EXPIRY_EXPECTED.items():
    for _when, _offset in _EXPIRY_OFFSETS.items():
        def _make(op=_op, offset=_offset,
                  expected=_expected[list(_EXPIRY_OFFSETS)
                                     .index(_when)]):
            return lambda: _expiry_op(op, offset) is expected
        scenario("expiry-boundary", _op, _when)(_make())



def main():
    ids = [sid for sid, _ in SCENARIOS]
    assert len(ids) == len(set(ids)), "duplicate scenario ids"
    by_family = {}
    violations = []
    for sid, fn in SCENARIOS:
        by_family[sid[0]] = by_family.get(sid[0], 0) + 1
        try:
            ok = fn()
        except Exception as exc:  # noqa: BLE001 - reported below
            ok = False
            violations.append((sid, f"{type(exc).__name__}: {exc}"))
            continue
        if not ok:
            violations.append((sid, "invariant violated"))
    print("Attack scenario catalog (distinct combinations, "
          "deduplicated by id):")
    for family in sorted(by_family):
        print(f"  {family}: {by_family[family]}")
    print(f"  TOTAL distinct scenarios executed: {len(SCENARIOS)}")
    print(f"  invariant violations: {len(violations)}")
    for sid, detail in violations:
        print(f"  VIOLATION {sid}: {detail}")
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
