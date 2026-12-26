"""10,500 generated property/fuzz tests (seeded, deterministic).

Each generated case is an individual unittest test, so the runner's
count is real. Categories:
  2,000 normalisation-variant collisions
  3,000 model-based random operation sequences vs a reference dict
  2,000 Bloom no-false-negative / exact-confirmation properties
  1,500 email canonicalisation properties
  1,000 reservation TTL/token lifecycle properties
  1,000 adversarial-input robustness properties
Total: 10,500 generated tests.
"""
import random
import string
import unittest

from uniqueness import (
    BloomFilter, ShardedUniquenessStore, normalize_email,
    normalize_username,
)

TOKEN = "fuzz-reservation-token-012345"
WRONG = "fuzz-wrong-token-987654321"


def _store(**kw):
    kw.setdefault("num_shards", 4)
    kw.setdefault("bloom_capacity_per_shard", 128)
    kw.setdefault("vnodes_per_shard", 16)
    return ShardedUniquenessStore(**kw)


def _fullwidth(s):
    return "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch
                   for ch in s)


class _Generated(unittest.TestCase):
    pass


def _add(cls, prefix, count, make):
    for i in range(count):
        setattr(cls, f"test_{prefix}_{i:05d}", make(i))


# --- 2,000 normalisation variants -------------------------------------------
def _make_norm(i):
    def test(self):
        rng = random.Random(10_000 + i)
        base = "".join(rng.choices(string.ascii_lowercase, k=3)) + \
            "".join(rng.choices(string.ascii_lowercase + string.digits,
                                k=rng.randint(0, 12)))
        variant = rng.choice([base.upper(), f"  {base} ",
                              _fullwidth(base), _fullwidth(base.upper()),
                              base.capitalize()])
        self.assertEqual(normalize_username(variant), base)
        store = _store()
        self.assertTrue(store.claim("username", variant, "owner-a"))
        self.assertFalse(store.claim("username", base, "owner-b"))
        self.assertTrue(store.claim("username", base, "owner-a"))
    return test


class TestFuzzNormalize(_Generated):
    pass


_add(TestFuzzNormalize, "norm", 2000, _make_norm)


# --- 3,000 model-based sequences ---------------------------------------------
def _make_model(i):
    def test(self):
        rng = random.Random(20_000 + i)
        store = _store()
        reference = {}  # name -> owner
        names = [f"name{j}" for j in range(6)]
        owners = [f"owner{j}" for j in range(3)]
        for _ in range(25):
            name, owner = rng.choice(names), rng.choice(owners)
            op = rng.random()
            if op < 0.5:
                expected = reference.get(name, owner) == owner
                self.assertEqual(store.claim("username", name, owner),
                                 expected)
                if expected:
                    reference[name] = owner
            elif op < 0.8:
                self.assertEqual(store.check_available("username", name),
                                 name not in reference)
            else:
                expected = reference.get(name) == owner
                self.assertEqual(
                    store.release_claim("username", name, owner,
                                        cooldown_s=0), expected)
                if expected:
                    del reference[name]
        self.assertEqual(store.total_claimed, len(reference))
    return test


class TestFuzzModel(_Generated):
    pass


_add(TestFuzzModel, "model", 3000, _make_model)


# --- 2,000 Bloom properties ---------------------------------------------------
def _make_bloom(i):
    def test(self):
        rng = random.Random(30_000 + i)
        capacity = rng.choice([16, 64, 256])
        bloom = BloomFilter(capacity, rng.choice([0.001, 0.01, 0.1]))
        items = [f"u:item{i}-{j}" for j in range(rng.randint(1, 80))]
        for item in items:
            bloom.add(item)
        for item in items:  # no false negatives, ever
            self.assertIn(item, bloom)
        # Store answers stay exact even when Bloom is saturated.
        store = _store(num_shards=1, bloom_capacity_per_shard=16,
                       fp_rate=0.25)
        taken = [f"taken{i}-{j}" for j in range(20)]
        for j, name in enumerate(taken):
            self.assertTrue(store.claim("username", name, f"o{j}"))
        for name in taken:
            self.assertFalse(store.check_available("username", name))
        self.assertTrue(store.check_available("username", f"free{i}"))
    return test


class TestFuzzBloom(_Generated):
    pass


_add(TestFuzzBloom, "bloom", 2000, _make_bloom)


# --- 1,500 email properties -----------------------------------------------------
def _make_email(i):
    def test(self):
        rng = random.Random(40_000 + i)
        local = "".join(rng.choices(string.ascii_lowercase, k=6))
        domain = rng.choice(["example.com", "mail.example.org",
                             "münchen.de", "xn--mnchen-3ya.de",
                             "example.xn--p1ai"])
        canonical = normalize_email(f"{local}@{domain}")
        self.assertEqual(normalize_email(f" {local.upper()}@{domain.upper()} "),
                         canonical)
        # Dots/plus-tags are distinct mailboxes (documented policy).
        self.assertNotEqual(normalize_email(f"{local}+tag@{domain}"),
                            canonical)
        bad = rng.choice([f"{local}@@{domain}", f".{local}@{domain}",
                          f"{local}@nodot", f"{local}@-bad.com",
                          f"{local}@{domain}.", f"{local} @ {domain}"])
        with self.assertRaises(ValueError):
            normalize_email(bad)
    return test


class TestFuzzEmail(_Generated):
    pass


_add(TestFuzzEmail, "email", 1500, _make_email)


# --- 1,000 reservation lifecycle ------------------------------------------------
def _make_reservation(i):
    def test(self):
        rng = random.Random(50_000 + i)
        now = [1000.0]
        store = _store(clock=lambda: now[0])
        name = f"held{i}"
        ttl = rng.choice([10, 60, 900])
        self.assertTrue(store.reserve("username", name, TOKEN, ttl_s=ttl))
        self.assertFalse(store.check_available("username", name))
        self.assertFalse(store.claim("username", name, "other"))
        self.assertFalse(store.confirm_reservation("username", name,
                                                   WRONG, "other"))
        if rng.random() < 0.5:
            now[0] += ttl + 1  # expire: name frees, confirm must fail
            self.assertTrue(store.check_available("username", name))
            self.assertFalse(store.confirm_reservation(
                "username", name, TOKEN, "owner-a"))
            self.assertTrue(store.claim("username", name, "other"))
        else:
            self.assertTrue(store.confirm_reservation(
                "username", name, TOKEN, "owner-a"))
            self.assertFalse(store.claim("username", name, "other"))
            self.assertTrue(store.claim("username", name, "owner-a"))
    return test


class TestFuzzReservation(_Generated):
    pass


_add(TestFuzzReservation, "reservation", 1000, _make_reservation)


# --- 1,000 adversarial inputs -----------------------------------------------------
def _make_adversarial(i):
    def test(self):
        rng = random.Random(60_000 + i)
        alphabet = (string.printable + "éßа\u200b\u202e\x00ＡＢＣ"
                    "._-@!#$%")
        raw = "".join(rng.choices(alphabet, k=rng.randint(0, 40)))
        for fn in (normalize_username, normalize_email):
            try:
                canonical = fn(raw)
            except ValueError:
                continue
            # Anything accepted must be a fixed point of normalisation.
            self.assertEqual(fn(canonical), canonical)
        store = _store()
        try:
            store.claim("username", raw, "owner-a")
        except ValueError:
            pass  # rejection is fine; any other exception fails the test
    return test


class TestFuzzAdversarial(_Generated):
    pass


_add(TestFuzzAdversarial, "adversarial", 1000, _make_adversarial)


if __name__ == "__main__":
    unittest.main()
