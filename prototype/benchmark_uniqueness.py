"""Single-process benchmark: proves O(k) logic + lookup avoidance.

Honest scope: Python numbers on one machine, not production capacity.
Production latency = one RAM Bloom probe or one shard lookup + network.
"""
import time

from uniqueness import ShardedUniquenessStore

N = 100_000


def main():
    store = ShardedUniquenessStore(num_shards=64,
                                   bloom_capacity_per_shard=4096)
    start = time.perf_counter()
    for i in range(N):
        assert store.claim("username", f"user{i}", f"owner{i}")
    claim_s = time.perf_counter() - start

    start = time.perf_counter()
    for i in range(N):
        assert not store.check_available("username", f"user{i}")   # taken
        assert store.check_available("username", f"free{i}")       # free
    check_s = time.perf_counter() - start

    stats = store.stats()
    print(f"claims: {N} in {claim_s:.2f}s ({N / claim_s:,.0f}/s)")
    print(f"checks: {2 * N} in {check_s:.2f}s ({2 * N / check_s:,.0f}/s)")
    print(f"bloom_negative={stats['bloom_negative']} "
          f"exact_lookups={stats['exact_lookups']} "
          f"(free names should need ~0 exact lookups)")
    print(f"saturated_shards={store.saturated_shards()}")


if __name__ == "__main__":
    main()
