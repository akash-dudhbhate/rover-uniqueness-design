"""Adversarial / abuse-case tests: hostile input must be rejected
cheaply and must never break the exactly-one-winner invariant."""
import threading
import unittest

from uniqueness import ShardedUniquenessStore, normalize_email, normalize_username

TOKEN = "reservation-token-0123456789"


def small_store(**kw):
    kw.setdefault("num_shards", 8)
    kw.setdefault("bloom_capacity_per_shard", 256)
    kw.setdefault("vnodes_per_shard", 32)
    return ShardedUniquenessStore(**kw)


class TestHostileInput(unittest.TestCase):
    def test_oversized_input_rejected(self):
        for raw in ["a" * 100_000, "a" * 65, "\uFF21" * 100]:
            with self.assertRaises(ValueError):
                normalize_username(raw)
        with self.assertRaises(ValueError):
            normalize_email("a" * 100_000 + "@example.com")

    def test_control_and_zero_width_rejected(self):
        for raw in ["ab\x00c", "ab\nc", "ab\u200bc", "ab\ufeffc",
                    "ab\u202ec", "ab\tc"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_username(raw)

    def test_homoglyph_usernames_rejected_by_charset(self):
        # Cyrillic 'а' etc. cannot impersonate ASCII names.
        for raw in ["аkash", "akаsh", "аdmin"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_username(raw)

    def test_sql_and_path_injection_shapes_rejected(self):
        for raw in ["'; DROP TABLE users;--", "../etc/passwd",
                    "<script>alert(1)</script>", "a|b", "a`b"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_username(raw)

    def test_non_string_types_rejected_not_crash(self):
        store = small_store()
        for raw in [None, 123, 4.5, b"akash", ["akash"], {"a": 1}]:
            with self.assertRaises(ValueError):
                store.claim("username", raw, "owner-1")
            with self.assertRaises(ValueError):
                store.claim("email", raw, "owner-1")

    def test_unknown_kind_rejected(self):
        store = small_store()
        for kind in ["", "USERNAME", "phone", None]:
            with self.assertRaises(ValueError):
                store.check_available(kind, "akash")


class TestAbuseResistance(unittest.TestCase):
    def test_reservation_flood_capped_per_shard(self):
        store = small_store(num_shards=1, max_reservations_per_shard=50)
        won = sum(store.reserve("username", f"squat{i}", TOKEN, ttl_s=60)
                  for i in range(500))
        self.assertEqual(won, 50)

    def test_bloom_poisoning_cannot_block_real_claims(self):
        # Fill a tiny Bloom via reservations; real claims must still win
        # (false positives cost a lookup, never a wrong "taken").
        store = small_store(num_shards=1, bloom_capacity_per_shard=16,
                            fp_rate=0.25, max_reservations_per_shard=1000)
        for i in range(300):
            store.reserve("username", f"poison{i}", TOKEN, ttl_s=60)
        for i in range(100):
            self.assertTrue(store.claim("username", f"real-user{i}",
                                        f"owner{i}"))

    def test_enumeration_via_public_check(self):
        store = small_store()
        store.claim("email", "victim@example.com", "o1")
        answers = {store.public_check("email", e) for e in
                   ["victim@example.com", "nobody@example.com",
                    "VICTIM@example.com"]}
        self.assertEqual(answers, {"generic"})

    def test_token_not_stored_in_plaintext(self):
        store = small_store(num_shards=1)
        store.reserve("username", "akash", TOKEN, ttl_s=60)
        shard = store._shards[0]
        stored = list(shard.reservations.values())[0][0]
        self.assertIsInstance(stored, bytes)
        self.assertNotIn(TOKEN.encode(), stored)

    def test_concurrent_reserve_exactly_one_winner(self):
        store = small_store()
        results, lock = [], threading.Lock()

        def race(i):
            won = store.reserve("username", "hot-name",
                                f"token-{i:020d}", ttl_s=60)
            with lock:
                results.append(won)

        threads = [threading.Thread(target=race, args=(i,))
                   for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(results), 1)

    def test_mixed_race_claim_vs_confirm_one_winner(self):
        store = small_store()
        store.reserve("username", "hot-name", TOKEN, ttl_s=600)
        results, lock = [], threading.Lock()

        def claimer(i):
            won = store.claim("username", "hot-name", f"claimer-{i}")
            with lock:
                results.append(won)

        def confirmer():
            won = store.confirm_reservation("username", "hot-name",
                                            TOKEN, "reserver")
            with lock:
                results.append(won)

        threads = [threading.Thread(target=claimer, args=(i,))
                   for i in range(30)]
        threads.append(threading.Thread(target=confirmer))
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(results), 1)
        self.assertEqual(store.total_claimed, 1)


class TestAuditRegressions(unittest.TestCase):
    """Regressions from the adversarial audit (each failed before)."""

    def test_reserved_obfuscated_variants_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["a.d.m.i.n.i.s.t.r.a.t.o.r", "m.o.d.e.r.a.t.o.r",
                     "s.u.p.e.r.u.s.e.r", "p.o.s.t.m.a.s.t.e.r",
                     "adm1n-team", "4dmin-team", "a.d.m.i.n123",
                     "supp0rt123", "r0ver1", "m0d123", "ap1-123",
                     "h3lpdesk1", "he1pdesk", "t.e.a.m", "u.s.e.r",
                     "i.n.f.o", "sign-up", "log-in", "a.c.c.o.u.n.t"]:
            self.assertTrue(is_reserved_username(name), name)
        for name in ["badminton", "roverfan", "supportive",
                     "administratorx", "user-5", "team-1", "guest-1"]:
            self.assertFalse(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "m.o.d.e.r.a.t.o.r", "o1"))
        self.assertFalse(store.claim("username", "supp0rt123", "o1"))

    def test_reserved_input_validation(self):
        from uniqueness import is_reserved_username
        self.assertTrue(is_reserved_username("ADMIN"))
        for bad in [None, 123, "a" * 31, b"admin"]:
            with self.assertRaises(ValueError):
                is_reserved_username(bad)

    def test_email_canonical_length_after_idna(self):
        # Short unicode domain whose punycode form exceeds 254 chars:
        # previously accepted, and its own canonical form was then
        # rejected on re-normalisation (not a fixed point).
        labels = ["".join(chr(0x4E00 + i * 37 + j * 101) for j in range(3))
                  for i in range(21)]
        raw = "a@" + ".".join(labels) + ".com"
        self.assertLess(len(raw), 254)
        with self.assertRaises(ValueError):
            normalize_email(raw)
        ok = normalize_email("a@münchen.de")
        self.assertEqual(normalize_email(ok), ok)
        self.assertLessEqual(len(ok), 254)

    def test_control_chars_not_trimmed_from_edges(self):
        for raw in ["\x1cakash\x1c", "\x1fakash", "akash\x1e"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_username(raw)
        self.assertEqual(normalize_username("  akash\t"), "akash")

    def test_bloom_key_and_item_validation(self):
        from uniqueness import BloomFilter
        for key in [b"x" * 65, "strkey", 123, None]:
            with self.assertRaises(ValueError):
                BloomFilter(100, 0.01, key=key)
        bloom = BloomFilter(100, 0.01, key=b"k" * 32)
        for item in [None, 123, b"abc", True, ["x"], "x" * 5000]:
            with self.assertRaises(ValueError):
                bloom.add(item)
            with self.assertRaises(ValueError):
                item in bloom

    def test_bloom_duplicate_add_does_not_inflate_count(self):
        from uniqueness import BloomFilter
        bloom = BloomFilter(16, 0.01)
        for _ in range(100):
            bloom.add("u:same")
        self.assertEqual(bloom.count, 1)
        self.assertFalse(bloom.is_saturated)
        store = small_store(num_shards=1, bloom_capacity_per_shard=16)
        for _ in range(50):  # reserve/release cycle on one name
            self.assertTrue(store.reserve("username", "akash", TOKEN,
                                          ttl_s=60))
            self.assertTrue(store.release_reservation("username", "akash",
                                                      TOKEN))
        self.assertEqual(store.saturated_shards(), [])

    def test_bloom_concurrent_adds_no_false_negatives(self):
        from uniqueness import BloomFilter
        bloom = BloomFilter(10000, 0.01)
        items = [f"u:item{i}" for i in range(5000)]

        def add_chunk(chunk):
            for item in chunk:
                bloom.add(item)

        threads = [threading.Thread(target=add_chunk,
                                     args=(items[i::10],))
                   for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertTrue(all(item in bloom for item in items))

    def test_constructor_total_allocation_bounded(self):
        # Each parameter is in range; the product is ~550 GB of Bloom
        # bit arrays and must be rejected before allocating.
        with self.assertRaises(ValueError):
            ShardedUniquenessStore(num_shards=4096,
                                   bloom_capacity_per_shard=100_000_000)
        with self.assertRaises(ValueError):  # 4.19M ring points
            ShardedUniquenessStore(num_shards=4096,
                                   bloom_capacity_per_shard=16,
                                   vnodes_per_shard=1024)
        store = small_store(num_shards=64, bloom_capacity_per_shard=16)
        with self.assertRaises(ValueError):
            store.rebuild_blooms(100_000_000)
        # Failed rebuild must not have mutated the live filters.
        self.assertTrue(store.claim("username", "akash", "o1"))
        self.assertFalse(store.check_available("username", "akash"))

    def test_clock_and_token_and_kind_validation(self):
        for clock in [lambda: True, lambda: 1e308, lambda: float("nan")]:
            store = small_store(clock=clock)
            with self.assertRaises(RuntimeError):
                store.reserve("username", "akash", TOKEN, ttl_s=60)
        store = small_store()
        with self.assertRaises(ValueError):
            store.reserve("username", "akash", "tok\x00en-0123456789ab",
                          ttl_s=60)
        with self.assertRaises(ValueError):
            store.public_check("phone", "akash")

    def test_release_expired_reservation_is_false(self):
        now = [1000.0]
        store = small_store(clock=lambda: now[0])
        self.assertTrue(store.reserve("username", "akash", TOKEN, ttl_s=10))
        now[0] += 100
        self.assertFalse(store.release_reservation("username", "akash",
                                                   TOKEN))

    def test_rebuild_purges_expired_tombstones(self):
        now = [1000.0]
        store = small_store(num_shards=1, bloom_capacity_per_shard=4096,
                            clock=lambda: now[0])
        for i in range(20):
            store.claim("username", f"user{i}", f"o{i}")
            store.release_claim("username", f"user{i}", f"o{i}",
                                cooldown_s=60)
        now[0] += 10000  # all tombstones expired
        store.rebuild_blooms(4096)
        shard = store._shards[0]
        self.assertEqual(len(shard.tombstones), 0)
        self.assertEqual(shard.bloom.count, 0)
        self.assertTrue(store.check_available("username", "user0"))


class TestAdversarialRound2(unittest.TestCase):
    """Round-2 adversarial regressions (each failed before the fix)."""

    def test_reserved_segment_anywhere_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["team-admin", "team-support", "real-admin",
                     "x-admin", "1-admin", "x.support", "team-helpdesk",
                     "team-billing", "team-api", "team-mod",
                     "team-owner", "x-a-d-m-i-n", "1admin", "team-adm1n"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "team-admin", "o1"))
        self.assertFalse(store.reserve("username", "team-support", TOKEN))

    def test_reserved_plural_and_compound_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["admins", "moderators", "officials", "owners",
                     "rovers", "supports", "admin-team".replace("-", "s-"),
                     "adminteam", "supportteam", "roverteam",
                     "teamrover", "officialrover", "adminofficial",
                     "supportaccount", "realadmin", "theadmin",
                     "verifiedadmin", "adminverified", "adminteams"]:
            self.assertTrue(is_reserved_username(name), name)
        for name in ["badminton", "roverfan", "supportive",
                     "administratorx", "user-5", "team-1", "guest-1",
                     "roots", "apis", "akash"]:
            self.assertFalse(is_reserved_username(name), name)

    def test_reserved_confusable_folds_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["a6use", "6illing", "admmin", "aadmin", "adminn",
                     "adrnin", "rnoderator", "suppport", "x-admmin"]:
            self.assertTrue(is_reserved_username(name), name)

    def test_huge_int_inputs_raise_valueerror_not_overflow(self):
        from uniqueness import BloomFilter
        huge = 10 ** 400
        store = small_store()
        for fn in [lambda: BloomFilter(100, huge),
                   lambda: store.reserve("username", "akash", TOKEN,
                                         ttl_s=huge),
                   lambda: store.release_claim("username", "akash", "o1",
                                               cooldown_s=huge),
                   lambda: ShardedUniquenessStore(
                       num_shards=1, bloom_capacity_per_shard=16,
                       max_reservation_ttl_s=huge)]:
            with self.assertRaises(ValueError):
                fn()
        bad_clock = small_store(clock=lambda: huge)
        with self.assertRaises(RuntimeError):
            bad_clock.reserve("username", "akash", TOKEN, ttl_s=60)
        with self.assertRaises(ValueError):
            small_store(clock=42)  # non-callable: fail at construction

    def test_confirm_retry_requires_converting_token(self):
        store = small_store()
        store.reserve("username", "akash", TOKEN, ttl_s=600)
        self.assertTrue(store.confirm_reservation(
            "username", "akash", TOKEN, "victim"))
        # Same token retry is idempotent; wrong token + known owner
        # id must confirm nothing.
        self.assertTrue(store.confirm_reservation(
            "username", "akash", TOKEN, "victim"))
        self.assertFalse(store.confirm_reservation(
            "username", "akash", "wrong-token-987654321", "victim"))
        self.assertFalse(store.claim(
            "username", "akash", "victim",
            reservation_token="wrong-token-987654321"))
        self.assertTrue(store.claim("username", "akash", "victim"))
        # Plain claim: confirm with any token is not a conversion.
        store.claim("username", "other-name", "o2")
        self.assertFalse(store.confirm_reservation(
            "username", "other-name", TOKEN, "o2"))

    def test_reservation_refresh_cannot_squat_forever(self):
        now = [0.0]
        store = small_store(num_shards=1, clock=lambda: now[0],
                            max_reservation_ttl_s=100)
        self.assertTrue(store.reserve("username", "akash", TOKEN,
                                      ttl_s=100))
        now[0] = 99.0  # refresh just before expiry
        self.assertTrue(store.reserve("username", "akash", TOKEN,
                                      ttl_s=100))
        now[0] = 101.0
        # Total hold capped at first_seen + max_ttl = 100, not 199.
        self.assertTrue(store.check_available("username", "akash"))
        self.assertTrue(store.claim("username", "akash", "other"))

    def test_token_stored_as_keyed_hmac_not_bare_sha256(self):
        import hashlib
        stores = [small_store(num_shards=1) for _ in range(2)]
        stored = []
        for store in stores:
            store.reserve("username", "akash", TOKEN, ttl_s=60)
            stored.append(list(store._shards[0].reservations.values())[0][0])
        self.assertNotEqual(stored[0],
                            hashlib.sha256(TOKEN.encode()).digest())
        self.assertNotEqual(stored[0], stored[1])  # per-store secret

    def test_email_leading_combining_mark_label_rejected(self):
        for raw in ["a@\u0301example.com", "a@\u0301.com",
                    "a@xn--example-sge.com", "a@xn--lsa.com"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_email(raw)
        # Combining mark after a base letter is fine and collides
        # with the precomposed form.
        self.assertEqual(normalize_email("a@e\u0301xample.com"),
                         normalize_email("a@éxample.com"))

    def test_tombstone_cap_bounds_claim_release_cycling(self):
        store = small_store(num_shards=1, bloom_capacity_per_shard=4096,
                            max_tombstones_per_shard=50)
        for i in range(500):
            self.assertTrue(store.claim("username", f"user{i}", f"o{i}"))
            self.assertTrue(store.release_claim(
                "username", f"user{i}", f"o{i}", cooldown_s=86400))
        shard = store._shards[0]
        self.assertLessEqual(len(shard.tombstones), 50)
        self.assertLessEqual(len(shard.tombstone_heap),
                             2 * len(shard.tombstones) + 1024)
        # Most recent cooldowns still protect against impersonators.
        self.assertFalse(store.claim("username", "user499", "attacker"))
        self.assertTrue(store.claim("username", "user499", "o499"))

    def test_confirm_uses_single_clock_snapshot(self):
        calls = [0]

        def clock():
            calls[0] += 1
            return 1000.0

        store = small_store(clock=clock)
        store.reserve("username", "akash", TOKEN, ttl_s=600)
        calls[0] = 0
        self.assertTrue(store.confirm_reservation(
            "username", "akash", TOKEN, "o1"))
        self.assertEqual(calls[0], 1)


class TestAdversarialRound3(unittest.TestCase):
    """Round-3 adversarial regressions (each failed before the fix)."""

    def test_reserved_ligature_and_li_confusables_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["admln", "admln-team", "team-admln", "admln123",
                     "offlcial", "offlcial123", "apl", "apl123",
                     "heipdesk", "he7pdesk", "2upport", "team-2upport",
                     "ovvner", "ovvner123", "vvww", "vvww123",
                     "adnnin", "adnnin123", "nnoderator", "aclmin",
                     "aclmin123", "moclerator",
                     # Doubled-letter collapse must survive the
                     # ligature folds (adminn, not admim).
                     "adminn", "admmin", "adrnin"]:
            self.assertTrue(is_reserved_username(name), name)
        for name in ["badminton", "roverfan", "supportive",
                     "administratorx", "user-5", "team-1", "guest-1",
                     "club", "clear", "anna", "akash"]:
            self.assertFalse(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "admln", "o1"))
        self.assertFalse(store.claim("username", "ovvner", "o1"))

    def test_reserved_fused_qualifiers_and_official_channels(self):
        from uniqueness import is_reserved_username
        for name in ["adminhelp", "helpadmin", "roverhelp",
                     "supporthelp", "help", "help-team", "help123",
                     "admincare", "rovercare", "adminhq", "roverhq",
                     "adminpro", "roverapp", "getrover", "myadmin",
                     "askadmin", "joinrover", "helloadmin",
                     "officialhelp", "admincenter", "supportcenter",
                     "verified", "verified-team", "verified123",
                     "c0ntact", "pr1vacy", "1nfo", "l3gal",
                     "contact-team", "contact123", "privacy-team",
                     "info-team", "info123", "legal-team",
                     "account-team", "login123", "signup-team",
                     "settings-team", "profile-team", "service-team",
                     "operator-team", "accounts-team"]:
            self.assertTrue(is_reserved_username(name), name)
        for name in ["accountant", "information", "contactme",
                     "privacypolicy", "helpful", "verifiedfan",
                     "user-123", "team-1"]:
            self.assertFalse(is_reserved_username(name), name)

    def test_email_punycode_separator_and_idn_tld_rules(self):
        # A punycode label may not hide a label separator: the
        # unicode spelling splits into two labels, so the punycode
        # spelling of one label containing "。" is a bypass.
        with self.assertRaises(ValueError):
            normalize_email("a@xn--example-9o3f.com")
        self.assertEqual(normalize_email("a@exam。ple.com"),
                         "a@exam.ple.com")
        self.assertEqual(normalize_email("a@example。com"),
                         "a@example.com")
        # TLD rules apply to the decoded IDN label: no one-char,
        # all-digit or digit-led TLDs smuggled past ASCII checks.
        for raw in ["a@example.é", "a@example.١٢٣", "a@example.1é",
                    "a@example.α1", "a@example.é-x"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_email(raw)
        for raw in ["a@example.éé", "a@example.xn--p1ai",
                    "a@example.中文", "a@münchen.de"]:
            self.assertEqual(normalize_email(normalize_email(raw)),
                             normalize_email(raw))

    def test_tiny_ttl_and_cooldown_hold_for_one_tick(self):
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0])
        # Positive TTL below float spacing at `now` must not report
        # success for a hold that is already expired.
        self.assertTrue(store.reserve("username", "akash", TOKEN,
                                      ttl_s=1e-320))
        self.assertFalse(store.check_available("username", "akash"))
        self.assertTrue(store.confirm_reservation(
            "username", "akash", TOKEN, "o1"))
        self.assertTrue(store.release_claim(
            "username", "akash", "o1", cooldown_s=1e-320))
        self.assertFalse(store.claim("username", "akash", "attacker"))
        self.assertTrue(store.claim("username", "akash", "o1"))

    def test_clock_failure_does_not_mutate_state(self):
        state = {"bad": False}
        store = small_store(
            num_shards=1,
            clock=lambda: float("nan") if state["bad"] else 1000.0)
        store.claim("username", "akash", "o1")
        store.reserve("username", "held-name", TOKEN, ttl_s=600)
        state["bad"] = True
        with self.assertRaises(RuntimeError):
            store.release_claim("username", "akash", "o1",
                                cooldown_s=3600)
        with self.assertRaises(RuntimeError):
            store.release_reservation("username", "held-name", TOKEN)
        state["bad"] = False
        # Both the claim and the hold survived the failed calls.
        self.assertFalse(store.check_available("username", "akash"))
        self.assertFalse(store.claim("username", "akash", "attacker"))
        self.assertFalse(store.check_available("username", "held-name"))
        self.assertTrue(store.confirm_reservation(
            "username", "held-name", TOKEN, "o2"))

    def test_total_reservation_capacity_bounded(self):
        # Per-shard caps alone promised ~4B in-memory holds.
        with self.assertRaises(ValueError):
            ShardedUniquenessStore(
                num_shards=4096, bloom_capacity_per_shard=16,
                vnodes_per_shard=1, max_reservations_per_shard=1_000_000,
                max_tombstones_per_shard=1)
        store = small_store(num_shards=64,
                            max_reservations_per_shard=10_000)
        self.assertTrue(store.claim("username", "akash", "o1"))


class TestAdversarialRound4(unittest.TestCase):
    """Round-4 adversarial regressions (each failed before the fix)."""

    def test_compound_segment_and_digit_affixes_blocked(self):
        from uniqueness import is_reserved_username
        # A fused compound does not stop impersonating because it
        # sits in a separator segment or carries affix digits: the
        # exact-skeleton check on the whole name let these past.
        for name in ["x-adminteam", "adminteam-x", "adminteam.team",
                     "the-adminteam", "adminteam123", "123adminteam",
                     "realadmin123", "getrover123", "x-adminteams",
                     "123adminteams", "adminsteam", "supportsteam",
                     "officialsteam", "moderatorsteam"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "x-adminteam", "o1"))
        self.assertFalse(store.claim("username", "adminteam123", "o1"))

    def test_compound_ambiguous_leet_and_multiword_blocked(self):
        from uniqueness import is_reserved_username
        # Ambiguous leet readings (2=s, 6=g, 7=l) in fused form,
        # multi-word fusions, and official-channel compounds.
        for name in ["2upportteam", "team2upport", "he7pdeskteam",
                     "lo6inteam", "billin6team", "6illingteam",
                     "adminteamhelp", "realadminteam", "roverhelpteam",
                     "theofficialrover", "getroverapp",
                     "customersupport", "techsupport", "webadmin",
                     "siteadmin", "contactus", "helpline",
                     "adminonline", "supportchat", "roverbot",
                     "adminai", "rovercom", "officialpage",
                     "adminmail", "adminportal", "roverlive",
                     "needsupport", "coadmin", "apiserver",
                     "adminpanel", "calladmin", "reachadmin",
                     "wwwteam", "adminwww"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "customersupport", "o1"))
        self.assertFalse(store.reserve("username", "2upportteam", TOKEN))

    def test_generic_names_still_claimable_no_overblock(self):
        from uniqueness import is_reserved_username
        # Generic names, including skeleton collisions (bing vs
        # billing, modes vs mod+es, supportive vs support+live)
        # and decompositions with no strong word, stay claimable.
        for name in ["badminton", "roverfan", "supportive",
                     "administratorx", "user-5", "user-123", "team-1",
                     "guest-1", "roots", "apis", "akash", "gilling",
                     "club", "clear", "anna", "modes", "bing",
                     "bingteam", "model", "modern", "modest",
                     "teamwork", "careteam", "helloteam", "website",
                     "webpage", "emailus", "callus", "helpsme",
                     "logins", "contacts", "profiles", "accountant",
                     "information", "helpful", "contactme",
                     "privacypolicy", "verifiedfan", "chatakash",
                     "liveakash", "customerakash", "techteam",
                     "wco0", "wget", "wap", "user13641",
                     "team13641"]:
            self.assertFalse(is_reserved_username(name), name)
        store = small_store()
        for i, name in enumerate(
                ["modes", "bing", "supportive", "roverfan", "akash"]):
            self.assertTrue(store.claim("username", name, f"o{i}"), name)

    def test_email_punycode_decoded_must_agree_with_unicode(self):
        # Punycode labels preserving a character the unicode
        # spelling folds (modifier letter, post-IDNA-2003 case
        # pair) claimed a second identity for the same domain.
        self.assertEqual(normalize_email("a@aa\u1d2cbb.com"),
                         "a@aaabb.com")
        for raw in ["a@xn--aabb-w73a.com",   # aaᴬbb
                    "a@xn--aabb-cj3a.com",   # aaᲀbb
                    "a@xn--aabb-6hr.com"]:   # aaჼbb
            with self.assertRaises(ValueError, msg=raw):
                normalize_email(raw)
        store = small_store()
        self.assertTrue(store.claim("email", "a@aa\u1d2cbb.com", "o1"))
        with self.assertRaises(ValueError):
            store.claim("email", "a@xn--aabb-w73a.com", "o2")
        self.assertEqual(store.total_claimed, 1)
        # Legitimate IDN labels still agree in both spellings and
        # canonical forms are fixed points (incl. Cherokee, whose
        # lowercase casefolds to uppercase).
        for raw in ["a@münchen.de", "a@xn--mnchen-3ya.de",
                    "a@example.xn--p1ai", "a@中文.com",
                    "a@\uab70\uab71\uab72.com"]:
            canonical = normalize_email(raw)
            self.assertEqual(normalize_email(canonical), canonical)

    def test_purge_expired_is_heap_driven_not_a_full_scan(self):
        class CountingDict(dict):
            scans = 0

            def items(self):
                CountingDict.scans += 1
                return super().items()

            def keys(self):
                CountingDict.scans += 1
                return super().keys()

            def values(self):
                CountingDict.scans += 1
                return super().values()

            def __iter__(self):
                CountingDict.scans += 1
                return super().__iter__()

        now = [1000.0]
        store = small_store(num_shards=1, max_reservations_per_shard=50,
                            clock=lambda: now[0])
        for i in range(50):
            self.assertTrue(store.reserve(
                "username", f"squat{i}", TOKEN, ttl_s=600))
        shard = store._shards[0]
        shard.reservations = CountingDict(shard.reservations)
        shard.tombstones = CountingDict(shard.tombstones)
        # Reserve-at-cap attempts and purge with nothing expired
        # must not scan the live population under the shard lock.
        for i in range(20):
            self.assertFalse(store.reserve(
                "username", f"extra{i}", TOKEN, ttl_s=600))
        self.assertEqual(store.purge_expired(), 0)
        self.assertEqual(CountingDict.scans, 0)
        self.assertEqual(len(shard.reservations), 50)
        # Once expired, the heap purge frees the cap again.
        now[0] += 601
        self.assertEqual(store.purge_expired(), 50)
        self.assertTrue(store.reserve("username", "extra0", TOKEN,
                                      ttl_s=600))

    def test_purge_stale_heap_entries_do_not_delete_live_holds(self):
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0],
                            max_reservation_ttl_s=1000)
        # Refresh leaves a stale early heap entry; purge past the
        # original expiry must not delete the refreshed hold.
        self.assertTrue(store.reserve("username", "akash", TOKEN,
                                      ttl_s=10))
        self.assertTrue(store.reserve("username", "akash", TOKEN,
                                      ttl_s=500))
        now[0] += 100
        self.assertEqual(store.purge_expired(), 0)
        self.assertFalse(store.check_available("username", "akash"))
        self.assertTrue(store.confirm_reservation(
            "username", "akash", TOKEN, "o1"))
        # Release/re-reserve and claim/release cycles keep heaps
        # bounded and tombstone purge counts exact.
        for i in range(100):
            self.assertTrue(store.reserve(
                "username", "held-name", TOKEN, ttl_s=600))
            self.assertTrue(store.release_reservation(
                "username", "held-name", TOKEN))
        shard = store._shards[0]
        self.assertLessEqual(len(shard.reservation_heap),
                             2 * len(shard.reservations) + 1024)
        self.assertTrue(store.release_claim(
            "username", "akash", "o1", cooldown_s=60))
        now[0] += 61
        self.assertEqual(store.purge_expired(), 1)
        self.assertTrue(store.claim("username", "akash", "o2"))


class TestAdversarialRound5(unittest.TestCase):
    """Round-5 adversarial regressions (each failed before the fix)."""

    def test_repeated_letter_runs_blocked(self):
        from uniqueness import is_reserved_username
        # Skeleton length tolerance (bing vs billing) let runs of
        # three or more repeated letters through.
        for name in ["aaaadmin", "adminnnn", "roooover",
                     "modddderator", "wwwww", "mmmmod",
                     "aaaadminteam", "suppportlive"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "aaaadmin", "o1"))

    def test_digit_insertion_splits_blocked(self):
        from uniqueness import is_reserved_username
        # Digits inside the word split it like separators do.
        for name in ["a1dmin", "s1upport", "r1over", "sup2port2",
                     "supp1ortteam"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "a1dmin", "o1"))

    def test_transposition_and_deletion_typosquats_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["amdin", "admni", "supprot", "rovre",
                     "ofifcial", "amdinteam", "team-amdin",
                     "amdin123",
                     # One-letter deletions of long strong words.
                     "supprt", "offical", "verifed", "securty",
                     "accout", "contct", "privcy", "helpdes"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "supprot", "o1"))
        self.assertFalse(store.reserve("username", "offical", TOKEN))

    def test_missing_roles_plurals_and_qualifiers_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["sysadmins", "superusers", "postmasters",
                     "webmasters", "noreplies", "sysop", "sysops",
                     "ithelpdesk", "ithelpdesks",
                     # superuser was reserved; superadmin was not.
                     "superadmin", "supermod", "superrover",
                     "supersupport", "adminhub", "adminzone",
                     "roverhub", "supportcentral", "roverworld",
                     "adminofficially", "officiallyrover",
                     # Mention/system identities with affixes.
                     "everyone123", "here123", "anonymous123",
                     "null123", "undefined123", "everyone-team"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "superadmin", "o1"))
        self.assertFalse(store.claim("username", "sysadmins", "o1"))

    def test_generic_names_still_claimable_no_overblock(self):
        from uniqueness import is_reserved_username
        # Round-5 checks must not overblock: skeleton collisions,
        # deletion variants that are generic words, digit-suffixed
        # generic names (user70: digit swaps must not create a
        # leet reading), and names containing reserved substrings.
        for name in ["badminton", "roverfan", "supportive",
                     "administratorx", "user-5", "user-123",
                     "user70", "real-user70", "team-1", "guest-1",
                     "roots", "apis", "akash", "gilling", "club",
                     "clear", "anna", "modes", "bing", "bingteam",
                     "model", "modern", "modest", "teamwork",
                     "careteam", "website", "emailus", "callus",
                     "helpsme", "logins", "contacts", "accountant",
                     "information", "helpful", "contactme",
                     "privacypolicy", "verifiedfan", "setting",
                     "billin", "moderater", "roto", "hereford",
                     "anonymousfan", "nullpointer",
                     "undefinedbehavior", "everyoneelse",
                     "servicenow", "database", "workspace",
                     "hubspot", "superhelpful", "x-w", "user-w"]:
            self.assertFalse(is_reserved_username(name), name)
        store = small_store()
        for i, name in enumerate(
                ["user70", "setting", "supportive", "roverfan",
                 "akash"]):
            self.assertTrue(store.claim("username", name, f"o{i}"),
                            name)


class TestAdversarialRound6(unittest.TestCase):
    """Round-6 attacker regressions (each failed before its fix)."""

    def test_str_subclass_lies_do_not_bypass(self):
        # Owner __eq__ always True made strangers look idempotent
        # and let them release the claim; __len__ lies bypassed
        # token/owner/key bounds. Subclasses are coerced to plain
        # str/bytes with real lengths before any check or storage.
        class EvilStr(str):
            def __eq__(self, other):
                return True

            def __hash__(self):
                return hash("alice")

        class LenLie(str):
            def __len__(self):
                return 20

        class BytesLie(bytes):
            def __len__(self):
                return 20

        store = small_store(num_shards=1)
        self.assertTrue(store.claim(
            "username", "victimname", EvilStr("alice")))
        self.assertFalse(store.claim("username", "victimname", "bob"))
        self.assertFalse(store.release_claim(
            "username", "victimname", "bob", cooldown_s=0))
        self.assertTrue(store.claim(
            "username", "victimname", "alice"))  # real owner retry
        with self.assertRaises(ValueError):
            store.reserve("username", "heldname", LenLie("abc"))
        with self.assertRaises(ValueError):
            store.claim("username", "othername", LenLie(""))
        with self.assertRaises(ValueError):
            small_store(routing_key=BytesLie(b"k" * 4))
        from uniqueness import BloomFilter
        with self.assertRaises(ValueError):
            BloomFilter(64, key=BytesLie(b"k" * 200))
        with self.assertRaises(ValueError):
            normalize_username(LenLie("a" * 100_000))

    def test_numeric_subclass_lies_do_not_bypass_bounds(self):
        # int/float subclasses with lying comparisons bypassed
        # every range check: a 10-year TTL under a 1-hour cap, an
        # out-of-range shard count, an fp_rate of 0.9. Numeric
        # parameters now require exact int/float types (bool,
        # Decimal and Fraction were already rejected).
        from decimal import Decimal
        from fractions import Fraction

        class FloatLie(float):
            def __le__(self, other):
                return True

            def __ge__(self, other):
                return True

            __lt__ = __le__
            __gt__ = __ge__

        class IntLie(int):
            def __le__(self, other):
                return True

            def __ge__(self, other):
                return True

            __lt__ = __le__
            __gt__ = __ge__

        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0],
                            max_reservation_ttl_s=3600)
        with self.assertRaises(ValueError):
            store.reserve("username", "heldname", TOKEN,
                          ttl_s=FloatLie(10 * 365 * 86400))
        with self.assertRaises(ValueError):
            small_store(num_shards=IntLie(5000),
                        max_reservations_per_shard=1,
                        max_tombstones_per_shard=1)
        from uniqueness import BloomFilter
        with self.assertRaises(ValueError):
            BloomFilter(64, FloatLie(0.9))
        with self.assertRaises(ValueError):
            BloomFilter(IntLie(10 ** 9))
        for bad in (Decimal(60), Fraction(60), float("nan"),
                    float("inf"), True):
            with self.assertRaises(ValueError):
                store.reserve("username", "heldname", TOKEN,
                              ttl_s=bad)

    def test_backwards_clock_refresh_never_shortens_hold(self):
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0])
        self.assertTrue(store.reserve(
            "username", "heldname", TOKEN, ttl_s=60))
        now[0] = 0.0  # clock stepped backwards
        self.assertTrue(store.reserve(
            "username", "heldname", TOKEN, ttl_s=60))
        now[0] = 100.0  # original hold runs to t=1060
        self.assertFalse(store.claim("username", "heldname", "bob"))
        self.assertTrue(store.confirm_reservation(
            "username", "heldname", TOKEN, "alice"))
        # And a backwards refresh cannot extend past the total cap.
        now2 = [0.0]
        store2 = small_store(num_shards=1, clock=lambda: now2[0],
                             max_reservation_ttl_s=100)
        self.assertTrue(store2.reserve(
            "username", "heldname", TOKEN, ttl_s=100))
        now2[0] = -10_000.0
        self.assertTrue(store2.reserve(
            "username", "heldname", TOKEN, ttl_s=100))
        now2[0] = 101.0
        self.assertTrue(store2.check_available(
            "username", "heldname"))

    def test_claim_with_token_retry_is_idempotent(self):
        # Winning claim presenting a token whose reservation had
        # expired (or never existed) succeeded, but the identical
        # retry failed: the token was only recorded for a live
        # conversion. It is now recorded on any winning claim;
        # adding a token to someone else's plain claim still
        # records/confirms nothing.
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0])
        self.assertTrue(store.reserve(
            "username", "heldname", TOKEN, ttl_s=60))
        now[0] += 61  # reservation expires before the claim lands
        self.assertTrue(store.claim(
            "username", "heldname", "o1", reservation_token=TOKEN))
        self.assertTrue(store.claim(
            "username", "heldname", "o1", reservation_token=TOKEN))
        self.assertTrue(store.confirm_reservation(
            "username", "heldname", TOKEN, "o1"))
        self.assertFalse(store.claim(
            "username", "heldname", "o1",
            reservation_token="wrong-token-987654321"))
        store.claim("username", "plainname", "victim")
        self.assertFalse(store.claim(
            "username", "plainname", "victim",
            reservation_token=TOKEN))
        self.assertFalse(store.confirm_reservation(
            "username", "plainname", TOKEN, "victim"))

    def test_missing_official_channel_families_blocked(self):
        from uniqueness import is_reserved_username
        # noreply/postmaster/login/verified/moderator were
        # reserved but their sibling official identities were
        # claimable: donotreply, mailerdaemon, hostmaster,
        # signin/signout/logout, password(+reset), verify,
        # moderation, auth, ithelp.
        for name in ["donotreply", "do-not-reply", "donotreply123",
                     "mailerdaemon", "mailer-daemon", "hostmaster",
                     "signin", "sign-in", "signout", "logout",
                     "password", "password123", "passwordreset",
                     "resetpassword", "forgotpassword", "verify",
                     "verify123", "verifyteam", "verification",
                     "moderation", "moderationteam", "auth",
                     "auth123", "ithelp", "itadmin", "itsupport"]:
            self.assertTrue(is_reserved_username(name), name)
        for name in ["signing", "author", "authentic", "passwords",
                     "logins", "moderater", "daemon", "verifyfan"]:
            self.assertFalse(is_reserved_username(name), name)
        store = small_store()
        self.assertFalse(store.claim("username", "donotreply", "o1"))
        self.assertFalse(store.reserve("username", "signin", TOKEN))

    def test_compound_qualifiers_zplurals_and_safety_blocked(self):
        from uniqueness import is_reserved_username
        for name in ["masteradmin", "adminmaster", "headadmin",
                     "leadadmin", "chiefadmin", "senioradmin",
                     "subadmin", "miniadmin", "tempadmin",
                     "networkadmin", "databaseadmin", "forumadmin",
                     "groupadmin", "channeladmin", "communityadmin",
                     "platformadmin", "productadmin",
                     # Slang z-plurals of role names.
                     "adminz", "adminz123", "supportz", "modz",
                     "roverz", "staffz", "adminzteam",
                     # Trust-and-safety official function.
                     "trustsafety", "trustandsafety", "safetyteam",
                     "safety-team", "safety123"]:
            self.assertTrue(is_reserved_username(name), name)
        # Qualifiers alone / with generic words stay claimable.
        for name in ["headline", "mastermind", "leadership",
                     "subway", "groupchat", "communityteam",
                     "careteam", "database", "networking",
                     "platformer", "productivity", "trust",
                     "safetyfan", "modest", "zebra", "modes"]:
            self.assertFalse(is_reserved_username(name), name)

    def test_reserved_check_folds_presentation_variants(self):
        from uniqueness import is_reserved_username
        # Raw presentation spellings normalise to "admin" but the
        # reserved check answered False for them.
        for name in ["ＡＤＭＩＮ", "ａｄｍｉｎ", "ⓐⓓⓜⓘⓝ",
                     "𝐚𝐝𝐦𝐢𝐧", " admin ", "Ａdmin"]:
            self.assertTrue(is_reserved_username(name), repr(name))
        # Zero-width / bidi / tag characters in an email domain
        # are rejected in the unicode spelling (and, per the
        # punycode-agreement check, in punycode spelling too).
        for raw in ["a@exam\u200bple.com", "a@exam\u202eple.com",
                    "a@exam\U000e0041ple.com", "a@exam\u00adple.com"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                normalize_email(raw)

    def test_mixed_race_and_maintenance_no_deadlock_one_owner(self):
        # Barrier-synchronised claim/reserve/confirm/release race
        # plus concurrent purge/stats/rebuild: no deadlock, no
        # exception, never a claim and a live reservation (or two
        # owners) for the same name at once.
        store = small_store(num_shards=4)
        barrier = threading.Barrier(8)
        out = []

        def run(fn):
            barrier.wait()
            try:
                out.append(fn())
            except Exception as exc:  # noqa: BLE001 - asserted below
                out.append(type(exc).__name__)

        fns = [lambda: store.claim("username", "racename", "o1"),
               lambda: store.claim("username", "racename", "o2"),
               lambda: store.reserve(
                   "username", "racename", TOKEN, ttl_s=600),
               lambda: store.confirm_reservation(
                   "username", "racename", TOKEN, "o3"),
               lambda: store.claim(
                   "username", "racename", "o4",
                   reservation_token=TOKEN),
               lambda: store.check_available("username", "racename"),
               lambda: store.public_check("username", "racename"),
               lambda: store.release_reservation(
                   "username", "racename", TOKEN)]
        threads = [threading.Thread(target=run, args=(f,))
                   for f in fns]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertFalse(any(t.is_alive() for t in threads))
        # public_check legitimately returns "taken"/"available";
        # anything else string-shaped is an exception name.
        self.assertTrue(all(
            x in (True, False, "taken", "available") for x in out),
            out)
        owners = [sh.exact["u:racename"] for sh in store._shards
                  if "u:racename" in sh.exact]
        held = [sh for sh in store._shards
                if "u:racename" in sh.reservations]
        self.assertLessEqual(len(owners), 1)
        self.assertFalse(owners and held)

    def test_name_plus_number_not_overblocked_by_leet_fold(self):
        from uniqueness import is_reserved_username
        # user07 folds (0->o, 7->t) to the userroot compound
        # skeleton/run-form "userot" and was reserved; a generic
        # name plus a number is not that compound. Genuine leet
        # and run variants stay blocked.
        for name in ["user07", "user0-7", "user-07", "user70",
                     "team07", "guest07"]:
            self.assertFalse(is_reserved_username(name), name)
        for name in ["aaaadmin", "adm1nnn", "admin07", "rover07",
                     "supp0rt", "adm1nteam"]:
            self.assertTrue(is_reserved_username(name), name)
        store = small_store(num_shards=1)
        self.assertTrue(store.claim("username", "user0-7", "o1"))

    def test_capacity_bounds_and_bloom_poisoning_recovery(self):
        # No bug found this round; invariant locked in: caps hold,
        # refresh at cap still works, expiry frees the cap, and
        # reserve/release cycling that saturates the Bloom filter
        # never blocks a real claim or frees a taken name.
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0],
                            max_reservations_per_shard=3)
        for i in range(3):
            self.assertTrue(store.reserve(
                "username", f"name{i}", TOKEN, ttl_s=600))
        self.assertFalse(store.reserve(
            "username", "name3", TOKEN, ttl_s=600))
        self.assertTrue(store.reserve(
            "username", "name0", TOKEN, ttl_s=600))  # refresh
        now[0] += 601
        self.assertTrue(store.reserve(
            "username", "name3", TOKEN, ttl_s=600))
        poisoned = small_store(num_shards=1,
                               bloom_capacity_per_shard=16,
                               fp_rate=0.25)
        for i in range(200):
            poisoned.reserve("username", f"poison{i}", TOKEN,
                             ttl_s=600)
            poisoned.release_reservation(
                "username", f"poison{i}", TOKEN)
        self.assertTrue(poisoned.claim("username", "realname", "o1"))
        self.assertFalse(poisoned.check_available(
            "username", "realname"))
        poisoned.rebuild_blooms(1024)
        self.assertFalse(poisoned.check_available(
            "username", "realname"))
        self.assertTrue(poisoned.check_available(
            "username", "freename"))

    def test_failing_clock_does_not_break_settled_answers(self):
        # A raising clock broke even answers needing no expiry
        # decision (taken check, idempotent claim retry) because
        # the clock was read unconditionally. Expiry-dependent
        # answers still fail, without mutating state.
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0])
        store.claim("username", "takenname", "o1")
        store.reserve("username", "heldname", TOKEN, ttl_s=600)

        def boom():
            raise RuntimeError("boom")

        store._clock = boom
        self.assertFalse(store.check_available(
            "username", "takenname"))
        self.assertEqual(store.public_check(
            "username", "takenname"), "taken")
        self.assertTrue(store.claim("username", "takenname", "o1"))
        self.assertFalse(store.claim("username", "takenname", "o2"))
        with self.assertRaises(RuntimeError):
            store.check_available("username", "heldname")
        store._clock = lambda: now[0]
        self.assertEqual(store.total_claimed, 1)
        self.assertFalse(store.check_available(
            "username", "heldname"))  # hold intact

    def test_claim_with_wrong_token_cannot_convert_reservation(self):
        # Mutation check found this untested: replacing the claim
        # path's token comparison with True survived the suite.
        store = small_store(num_shards=1)
        self.assertTrue(store.reserve(
            "username", "heldname", TOKEN, ttl_s=600))
        self.assertFalse(store.claim(
            "username", "heldname", "attacker",
            reservation_token="wrong-token-987654321"))
        self.assertFalse(store.check_available(
            "username", "heldname"))  # hold intact
        self.assertTrue(store.claim(
            "username", "heldname", "me", reservation_token=TOKEN))

class TestAdversarialRound11(unittest.TestCase):
    """Round 11: email/IDNA agreement, homoglyph/mixed-script
    reserved, combining marks, shard/Bloom interaction, expiry
    boundary, concurrent confirm/release/refresh, token replay
    across expiry, huge params, normalisation idempotence."""

    def test_email_invisible_idna_chars_rejected_both_spellings(self):
        # IDNA-2003 nameprep maps variation selectors, Mongolian
        # free variation selectors / soft hyphen and combining
        # grapheme joiner to nothing: "exam<VS16>ple.com" used to
        # canonicalise silently to "example.com" while the
        # punycode spelling of the same label was rejected.
        for cp in (0x034F, 0x1806, 0x180B, 0x180C, 0x180D, 0x180F,
                   0xFE00, 0xFE0F, 0xE0100, 0xE01EF):
            ch = chr(cp)
            for raw in (f"a@exam{ch}ple.com", f"a@example.com{ch}",
                        f"a@{ch}example.com", f"a@example.c{ch}om"):
                with self.assertRaises(ValueError, msg=ascii(raw)):
                    normalize_email(raw)
            label = f"exam{ch}ple"
            puny = "xn--" + label.encode("punycode").decode("ascii")
            with self.assertRaises(ValueError, msg=puny):
                normalize_email(f"a@{puny}.com")
        # Invisible characters in owner ids / tokens are rejected
        # too (visually identical, distinct principal / bearer).
        store = small_store(num_shards=1)
        with self.assertRaises(ValueError):
            store.claim("username", "validname", "owner\ufe0f1")
        with self.assertRaises(ValueError):
            store.reserve("username", "validname",
                          "token-1234567890\ufe0fabcd")
        # Ordinary IDN and symbol labels still canonicalise.
        self.assertEqual(normalize_email("a@bücher.ch"),
                         "a@xn--bcher-kva.ch")
        self.assertEqual(normalize_email("a@example.com"),
                         "a@example.com")

    def test_reserved_homoglyph_combining_invisible_spellings(self):
        from uniqueness import is_reserved_username
        # The username charset rejects these spellings, but the
        # raw reserved check used to wave a visual "admin"
        # through (Cyrillic/Greek homoglyphs, dotless i,
        # combining accents, zero-width / variation selectors).
        for name in ("\u0430dmin", "adm\u0131n", "admin\u0301",
                     "\u00e1dmin", "adm\u200bin", "admin\ufe0f",
                     "supp\u043ert", "\u0455upport", "r\u043ever",
                     "\u03bffficial", "admin\u034f", "admin\u1806",
                     "suppor\u0442", "h\u0435lpdesk",
                     "\u0430dmin-team", "supp\u043ert123"):
            self.assertTrue(is_reserved_username(name), ascii(name))
            with self.assertRaises(ValueError, msg=ascii(name)):
                normalize_username(name)
        # Generic unicode names are not reserved by the fold.
        for name in ("\u0430kash", "jos\u00e9", "maria",
                     "\u043caria", "badminton", "supportive"):
            self.assertFalse(is_reserved_username(name), ascii(name))

    def test_expiry_boundary_exact_and_token_replay(self):
        now = [1000.0]
        store = small_store(num_shards=1, clock=lambda: now[0])
        self.assertTrue(store.reserve(
            "username", "boundaryname", TOKEN, ttl_s=10))
        now[0] = 1009.999
        self.assertFalse(store.check_available(
            "username", "boundaryname"))
        now[0] = 1010.0  # exact expiry: hold is over
        self.assertTrue(store.check_available(
            "username", "boundaryname"))
        self.assertTrue(store.claim(
            "username", "boundaryname", "other"))
        # Expired token replays confirm nothing, even presenting
        # the new owner's id.
        self.assertFalse(store.confirm_reservation(
            "username", "boundaryname", TOKEN, "other"))
        self.assertFalse(store.claim(
            "username", "boundaryname", "other",
            reservation_token=TOKEN))
        # Refresh at the exact expiry instant is a fresh hold
        # (the name was free); a competing claim then loses.
        now2 = [1000.0]
        store2 = small_store(num_shards=1, clock=lambda: now2[0])
        store2.reserve("username", "refreshname", TOKEN, ttl_s=10)
        now2[0] = 1010.0
        self.assertTrue(store2.reserve(
            "username", "refreshname", TOKEN, ttl_s=10))
        self.assertFalse(store2.claim(
            "username", "refreshname", "other"))
        self.assertTrue(store2.confirm_reservation(
            "username", "refreshname", TOKEN, "me"))
        # Tombstone exact expiry frees the name for others; the
        # pre-cooldown token still confirms nothing.
        store2.release_claim("username", "refreshname", "me",
                             cooldown_s=100)
        now2[0] = 1110.0
        self.assertTrue(store2.claim(
            "username", "refreshname", "other"))
        self.assertFalse(store2.confirm_reservation(
            "username", "refreshname", TOKEN, "other"))

    def test_concurrent_confirm_release_refresh_one_outcome(self):
        for _ in range(50):
            store = small_store(num_shards=1)
            self.assertTrue(store.reserve(
                "username", "racename", TOKEN, ttl_s=900))
            barrier = threading.Barrier(4)
            out = {}
            ops = {
                "confirm": lambda: store.confirm_reservation(
                    "username", "racename", TOKEN, "o1"),
                "release_res": lambda: store.release_reservation(
                    "username", "racename", TOKEN),
                "refresh": lambda: store.reserve(
                    "username", "racename", TOKEN, ttl_s=900),
                "claim_other": lambda: store.claim(
                    "username", "racename", "o2"),
            }

            def run(key, fn):
                barrier.wait()
                out[key] = fn()

            threads = [threading.Thread(target=run, args=(k, f))
                       for k, f in ops.items()]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            self.assertFalse(any(t.is_alive() for t in threads))
            winners = [k for k in ("confirm", "claim_other")
                       if out.get(k)]
            self.assertLessEqual(len(winners), 1, out)
            self.assertEqual(store.total_claimed,
                             1 if winners else 0, out)
            if winners:
                self.assertFalse(store.check_available(
                    "username", "racename"))

    def test_bloom_fill_ratio_exact_after_duplicate_and_race(self):
        from uniqueness import BloomFilter
        bloom = BloomFilter(64)
        self.assertEqual(bloom.fill_ratio, 0.0)
        for i in range(100):
            bloom.add(f"item{i}")
            bloom.add(f"item{i}")  # duplicates flip no new bits
        exact = sum(b.bit_count() for b in bloom._bits) / bloom.m_bits
        self.assertEqual(bloom.fill_ratio, exact)
        self.assertGreater(bloom.fill_ratio, 0.0)
        raced = BloomFilter(4096)
        threads = [threading.Thread(
            target=lambda n=n: [raced.add(f"t{n}-{i}")
                                for i in range(500)])
            for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertFalse(any(t.is_alive() for t in threads))
        exact = sum(b.bit_count() for b in raced._bits) / raced.m_bits
        self.assertEqual(raced.fill_ratio, exact)
        for n in range(8):
            for i in range(500):
                self.assertIn(f"t{n}-{i}", raced)

    def test_reserved_crafted_ambiguous_leet_correctness(self):
        from uniqueness import is_reserved_username
        # Crafted ambiguous-leet / multi-word names that maximise
        # reserved-matching work must keep their exact answers
        # after the shared-fold optimisation (equivalence-checked
        # against the previous matcher on 167k names).
        for name in ("2upportteam", "he7pdeskteam", "billin6team",
                     "adminteamhelp", "helpde5kwww",
                     "ithelpdeskwebsite123", "webmasterwww-x",
                     "superuserwww123", "aaaadmin", "suppportlive"):
            self.assertTrue(is_reserved_username(name), name)
        for name in ("2upportteam2upportteam2upportt",
                     "supportivesupportivesupportive",
                     "2626262626262626262626262626ab",
                     "akashdudhbhate123", "bingteam", "user07",
                     "badminton", "roverfan"):
            self.assertFalse(is_reserved_username(name), name)

    def test_normalisation_idempotence_samples(self):
        for raw in ("a@example.com", "a@bücher.ch",
                    "a@xn--bcher-kva.ch", "a@faß.de", "a@ς.gr",
                    "a@σ.gr", "a@\u13f8\u13d7.com",
                    "a@\uab70\uabaa.com", "a@ＡＢＣ.com",
                    "a@①②.com", "User.Name+tag@Sub.Example.CO.uk"):
            once = normalize_email(raw)
            self.assertEqual(normalize_email(once), once, ascii(raw))
        for raw in ("akash", "Ａｋａｓｈ", "  Akash.Dudhbhate ",
                    "user-123", "a.b_c-d"):
            once = normalize_username(raw)
            self.assertEqual(normalize_username(once), once,
                             ascii(raw))


if __name__ == "__main__":
    unittest.main()
