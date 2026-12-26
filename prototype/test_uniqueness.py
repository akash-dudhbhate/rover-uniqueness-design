"""Hand-written invariant tests for uniqueness.py (stdlib unittest)."""
import threading
import unittest

from uniqueness import (
    BloomFilter, ShardedUniquenessStore, canonical_key,
    is_reserved_username, normalize_email, normalize_username,
)

TOKEN = "reservation-token-0123456789"
TOKEN2 = "other-reservation-token-987654"


def small_store(**kw):
    kw.setdefault("num_shards", 8)
    kw.setdefault("bloom_capacity_per_shard", 256)
    kw.setdefault("vnodes_per_shard", 32)
    return ShardedUniquenessStore(**kw)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestNormalizeUsername(unittest.TestCase):
    def test_case_space_fullwidth_collide(self):
        self.assertEqual(normalize_username("  Akash "), "akash")
        self.assertEqual(normalize_username("ＡＫＡＳＨ"), "akash")
        self.assertEqual(normalize_username("AKASH"), "akash")

    def test_valid_forms(self):
        for name in ["abc", "a1b", "akash.dudhbhate", "a_b-c.d", "x" * 30]:
            self.assertEqual(normalize_username(name), name)

    def test_invalid_forms(self):
        for bad in ["ab", "x" * 31, "", "   ", "-abc", "abc-", ".abc",
                    "abc.", "a..b", "a.-b", "a__b", "a b", "a@b", "éabc",
                    "ab\u200bc", "a/b", "a\\b", None, 123, b"abc", "a" * 65]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                normalize_username(bad)

    def test_error_does_not_echo_input(self):
        try:
            normalize_username("secret-name!")
        except ValueError as exc:
            self.assertNotIn("secret", str(exc))


class TestNormalizeEmail(unittest.TestCase):
    def test_basic_and_case(self):
        self.assertEqual(normalize_email("  Akash@Example.COM "),
                         "akash@example.com")

    def test_idna_unicode_and_punycode_collide(self):
        self.assertEqual(normalize_email("a@münchen.de"),
                         normalize_email("a@xn--mnchen-3ya.de"))

    def test_punycode_tld_accepted(self):
        # Regression: naive tld.isalpha() rejects valid IDN TLDs.
        self.assertEqual(normalize_email("a@example.xn--p1ai"),
                         "a@example.xn--p1ai")

    def test_dots_and_plus_not_stripped(self):
        self.assertNotEqual(normalize_email("a.b+x@example.com"),
                            normalize_email("ab@example.com"))

    def test_invalid_emails(self):
        for bad in ["", "no-at", "a@@b.com", "a@b", "a@.com", "a@com.",
                    ".a@b.com", "a.@b.com", "a..b@c.com", "a@b..com",
                    "a@-b.com", "a@b-.com", "a@b.c", "a@b.123", "a b@c.com",
                    "a@b_c.com", "é@b.com", "a@[127.0.0.1]",
                    "a" * 65 + "@b.com", "a@" + "b" * 64 + ".com",
                    "a@xn--.com", None, 42, "a@b.com" + "x" * 300]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                normalize_email(bad)


class TestReserved(unittest.TestCase):
    def test_reserved_and_variants(self):
        for name in ["admin", "a.d.m.i.n", "adm1n", "admin-team",
                     "support123", "rover_official", "n0reply", "root"]:
            self.assertTrue(is_reserved_username(name), name)

    def test_unrelated_names_allowed(self):
        for name in ["badminton", "roverfan", "administratorx",
                     "supportive", "akash", "user-123", "team-1",
                     "guest-1", "user-5"]:
            self.assertFalse(is_reserved_username(name), name)


class TestBloom(unittest.TestCase):
    def test_no_false_negatives(self):
        bloom = BloomFilter(1000, 0.01)
        items = [f"u:user{i}" for i in range(1000)]
        for item in items:
            bloom.add(item)
        self.assertTrue(all(item in bloom for item in items))

    def test_false_positive_rate_roughly_as_designed(self):
        bloom = BloomFilter(10000, 0.01)
        for i in range(10000):
            bloom.add(f"u:taken{i}")
        fps = sum(f"u:free{i}" in bloom for i in range(10000))
        self.assertLess(fps, 300)  # ~1% expected; generous bound, seeded data

    def test_saturation_detected(self):
        bloom = BloomFilter(16, 0.01)
        for i in range(100):
            bloom.add(f"u:x{i}")
        self.assertTrue(bloom.is_saturated)
        self.assertGreater(bloom.estimated_fp_rate, 0.01)

    def test_invalid_params(self):
        for cap, fp in [(0, 0.01), (-1, 0.01), (True, 0.01), (100, 0),
                        (100, 1), (100, float("nan")), (10**12, 0.01)]:
            with self.assertRaises(ValueError):
                BloomFilter(cap, fp)


class TestStoreBasics(unittest.TestCase):
    def test_check_claim_taken(self):
        store = small_store()
        self.assertTrue(store.check_available("username", "akash"))
        self.assertTrue(store.claim("username", "Akash", "owner-1"))
        self.assertFalse(store.check_available("username", " AKASH "))
        self.assertFalse(store.claim("username", "akash", "owner-2"))
        self.assertEqual(store.total_claimed, 1)

    def test_idempotent_claim_same_owner(self):
        store = small_store()
        self.assertTrue(store.claim("username", "akash", "owner-1"))
        self.assertTrue(store.claim("username", "akash", "owner-1"))

    def test_namespaces_separate(self):
        store = small_store()
        self.assertTrue(store.claim("username", "akash", "o1"))
        self.assertTrue(store.claim("email", "akash@example.com", "o2"))
        self.assertNotEqual(canonical_key("username", "akash"),
                            canonical_key("email", "akash@example.com"))

    def test_reserved_never_claimable(self):
        store = small_store()
        for name in ["admin", "adm1n", "support-team"]:
            self.assertFalse(store.check_available("username", name))
            self.assertFalse(store.claim("username", name, "o1"))
            self.assertFalse(store.reserve("username", name, TOKEN))

    def test_bloom_negative_avoids_exact_lookup(self):
        store = small_store(bloom_capacity_per_shard=100000)
        for i in range(100):
            self.assertTrue(store.check_available("username", f"free{i}"))
        stats = store.stats()
        self.assertEqual(stats["bloom_negative"], 100)
        self.assertEqual(stats["exact_lookups"], 0)

    def test_tiny_bloom_still_correct(self):
        store = small_store(num_shards=1, bloom_capacity_per_shard=16,
                            fp_rate=0.25)
        for i in range(200):
            self.assertTrue(store.claim("username", f"taken{i}", f"o{i}"))
        for i in range(200):
            self.assertFalse(store.check_available("username", f"taken{i}"))
            self.assertFalse(store.claim("username", f"taken{i}", "other"))
        # Free names may hit Bloom FPs but exact store must answer free.
        for i in range(200):
            self.assertTrue(store.check_available("username", f"free{i}"))

    def test_invalid_constructor_bounds(self):
        for kw in [dict(num_shards=0), dict(num_shards=10**9),
                   dict(num_shards=2.5), dict(num_shards=True),
                   dict(routing_key=b"short"),
                   dict(max_reservations_per_shard=0),
                   dict(max_reservation_ttl_s=float("inf"))]:
            with self.assertRaises(ValueError, msg=str(kw)):
                small_store(**kw)

    def test_owner_validation(self):
        store = small_store()
        for owner in ["", "  ", " owner", "o" * 129, "a\x00b", None, 7]:
            with self.assertRaises(ValueError):
                store.claim("username", "akash", owner)


class TestPublicCheckPrivacy(unittest.TestCase):
    def test_email_existence_never_leaked(self):
        store = small_store()
        store.claim("email", "taken@example.com", "o1")
        self.assertEqual(store.public_check("email", "taken@example.com"),
                         "generic")
        self.assertEqual(store.public_check("email", "free@example.com"),
                         "generic")
        self.assertEqual(store.public_check("email", "not-an-email"),
                         "invalid")

    def test_username_public_check(self):
        store = small_store()
        store.claim("username", "akash", "o1")
        self.assertEqual(store.public_check("username", "akash"), "taken")
        self.assertEqual(store.public_check("username", "free-name"),
                         "available")
        self.assertEqual(store.public_check("username", "!!"), "invalid")
        self.assertEqual(store.public_check("username", "admin"), "taken")


class TestReservations(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = small_store(clock=self.clock)

    def test_reserve_blocks_others_confirm_wins(self):
        s = self.store
        self.assertTrue(s.reserve("username", "akash", TOKEN, ttl_s=60))
        self.assertFalse(s.check_available("username", "akash"))
        self.assertFalse(s.claim("username", "akash", "owner-2"))
        self.assertFalse(s.reserve("username", "akash", TOKEN2, ttl_s=60))
        self.assertFalse(s.confirm_reservation("username", "akash",
                                               TOKEN2, "owner-2"))
        self.assertTrue(s.confirm_reservation("username", "akash",
                                              TOKEN, "owner-1"))
        self.assertTrue(s.confirm_reservation("username", "akash",
                                              TOKEN, "owner-1"))  # idempotent
        self.assertFalse(s.claim("username", "akash", "owner-2"))

    def test_plain_claim_cannot_bypass_reservation_via_owner_guess(self):
        s = self.store
        s.reserve("username", "akash", TOKEN, ttl_s=60)
        # Even claiming as the "expected" owner fails without the token.
        self.assertFalse(s.claim("username", "akash", "owner-1"))
        self.assertTrue(s.claim("username", "akash", "owner-1",
                                reservation_token=TOKEN))

    def test_ttl_expiry_and_release(self):
        s = self.store
        s.reserve("username", "akash", TOKEN, ttl_s=60)
        self.clock.now += 61
        self.assertTrue(s.check_available("username", "akash"))
        self.assertFalse(s.confirm_reservation("username", "akash",
                                               TOKEN, "owner-1"))
        self.assertTrue(s.claim("username", "akash", "owner-2"))
        s.reserve("username", "other-name", TOKEN, ttl_s=60)
        self.assertFalse(s.release_reservation("username", "other-name",
                                               TOKEN2))
        self.assertTrue(s.release_reservation("username", "other-name",
                                              TOKEN))
        self.assertTrue(s.check_available("username", "other-name"))

    def test_token_and_ttl_validation(self):
        s = self.store
        for token in ["short", "", None, "x" * 257]:
            with self.assertRaises(ValueError):
                s.reserve("username", "akash", token)
        for ttl in [0, -1, float("nan"), float("inf"), 10**9, True]:
            with self.assertRaises(ValueError):
                s.reserve("username", "akash", TOKEN, ttl_s=ttl)

    def test_reservation_cap_and_purge(self):
        s = small_store(num_shards=1, max_reservations_per_shard=3,
                        clock=self.clock)
        for i in range(3):
            self.assertTrue(s.reserve("username", f"name{i}", TOKEN,
                                      ttl_s=60))
        self.assertFalse(s.reserve("username", "name3", TOKEN, ttl_s=60))
        self.clock.now += 61
        self.assertEqual(s.purge_expired(), 3)
        self.assertTrue(s.reserve("username", "name3", TOKEN, ttl_s=60))


class TestReleaseCooldown(unittest.TestCase):
    def test_tombstone_blocks_impersonator_not_owner(self):
        clock = FakeClock()
        s = small_store(clock=clock)
        s.claim("username", "akash", "owner-1")
        self.assertFalse(s.release_claim("username", "akash", "owner-2"))
        self.assertTrue(s.release_claim("username", "akash", "owner-1",
                                        cooldown_s=3600))
        self.assertFalse(s.check_available("username", "akash"))
        self.assertFalse(s.claim("username", "akash", "owner-2"))
        self.assertTrue(s.claim("username", "akash", "owner-1"))  # reclaim
        s.release_claim("username", "akash", "owner-1", cooldown_s=60)
        clock.now += 61
        self.assertTrue(s.check_available("username", "akash"))
        self.assertTrue(s.claim("username", "akash", "owner-2"))


class TestRoutingAndRebuild(unittest.TestCase):
    def test_same_key_same_shard_variants(self):
        s = small_store()
        self.assertEqual(s.shard_index_for("username", "Akash"),
                         s.shard_index_for("username", " AKASH "))

    def test_distribution_not_degenerate(self):
        s = small_store(num_shards=16, vnodes_per_shard=128)
        counts = [0] * 16
        for i in range(16000):
            counts[s.shard_index_for("username", f"user{i}")] += 1
        self.assertTrue(all(500 < c < 1500 for c in counts), counts)

    def test_keyed_routing_changes_placement(self):
        plain = small_store(num_shards=16)
        keyed = small_store(num_shards=16, routing_key=b"k" * 32)
        moved = sum(plain.shard_index_for("username", f"user{i}")
                    != keyed.shard_index_for("username", f"user{i}")
                    for i in range(1000))
        self.assertGreater(moved, 500)

    def test_rebuild_blooms_preserves_answers(self):
        clock = FakeClock()
        s = small_store(clock=clock)
        for i in range(100):
            s.claim("username", f"taken{i}", f"o{i}")
        s.reserve("username", "held-name", TOKEN, ttl_s=600)
        s.rebuild_blooms(4096)
        for i in range(100):
            self.assertFalse(s.check_available("username", f"taken{i}"))
        self.assertFalse(s.check_available("username", "held-name"))
        self.assertTrue(s.check_available("username", "never-seen"))


class TestConcurrency(unittest.TestCase):
    def test_100_threads_one_name_exactly_one_winner(self):
        s = small_store()
        results = []
        lock = threading.Lock()

        def race(i):
            won = s.claim("username", "viral-name", f"owner-{i}")
            with lock:
                results.append(won)

        threads = [threading.Thread(target=race, args=(i,))
                   for i in range(100)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(results), 1)
        self.assertEqual(s.total_claimed, 1)

    def test_200_threads_distinct_names_all_win(self):
        s = small_store()
        results = []
        lock = threading.Lock()

        def race(i):
            won = s.claim("username", f"user-{i}", f"owner-{i}")
            with lock:
                results.append(won)

        threads = [threading.Thread(target=race, args=(i,))
                   for i in range(200)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(results), 200)


if __name__ == "__main__":
    unittest.main()
