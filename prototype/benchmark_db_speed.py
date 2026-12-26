"""Local database-speed + store-latency benchmark harness.

SQLite (in-memory and temp-file WAL) models the production claim
store's index operations: point lookup by UNIQUE key, atomic
insert-if-absent (INSERT ... ON CONFLICT DO NOTHING, the claim),
update (release -> tombstone), multi-statement transaction
(reservation convert), and delete. The in-process
ShardedUniquenessStore is measured alongside for comparison.

HONEST SCOPE: this is a single-machine, single-process local
model. It is NOT production Redis/Postgres/Kafka proof, says
nothing about network hops, replication, failover, or 10B-row
behaviour, and must not be quoted as production capacity.

Run:  python3 benchmark_db_speed.py
"""
import os
import sqlite3
import statistics
import tempfile
import time

from uniqueness import ShardedUniquenessStore

DATASET = 100_000
SAMPLES = 20_000


def pct(samples_ns, q):
    ordered = sorted(samples_ns)
    idx = min(len(ordered) - 1, int(q * len(ordered)))
    return ordered[idx] / 1000.0  # microseconds


def report(label, samples_ns, total_s=None):
    n = len(samples_ns)
    throughput = n / (sum(samples_ns) / 1e9)
    print(f"  {label:<38} n={n:<7} p50={pct(samples_ns, 0.50):8.1f}us "
          f"p95={pct(samples_ns, 0.95):8.1f}us "
          f"p99={pct(samples_ns, 0.99):8.1f}us "
          f"mean={statistics.mean(samples_ns) / 1000:8.1f}us "
          f"~{throughput:,.0f} ops/s (sampled)")


def time_op(fn, samples=SAMPLES):
    out = []
    for i in range(samples):
        start = time.perf_counter_ns()
        fn(i)
        out.append(time.perf_counter_ns() - start)
    return out


def sqlite_bench(label, conn):
    print(f"SQLite {label}: dataset={DATASET:,} rows, "
          f"samples/op={SAMPLES:,}")
    conn.execute(
        "CREATE TABLE claims (key TEXT PRIMARY KEY, owner TEXT, "
        "state TEXT, expiry REAL)")
    conn.execute("CREATE INDEX idx_claims_state ON claims(state)")
    conn.executemany(
        "INSERT INTO claims VALUES (?, ?, 'claimed', NULL)",
        [(f"u:user{i}", f"owner{i}") for i in range(DATASET)])
    conn.commit()
    cur = conn.cursor()

    report("point lookup HIT (PK index)", time_op(
        lambda i: cur.execute(
            "SELECT owner FROM claims WHERE key=?",
            (f"u:user{i % DATASET}",)).fetchone()))
    report("point lookup MISS (PK index)", time_op(
        lambda i: cur.execute(
            "SELECT owner FROM claims WHERE key=?",
            (f"u:free{i}",)).fetchone()))
    report("index scan by state (LIMIT 10)", time_op(
        lambda i: cur.execute(
            "SELECT key FROM claims WHERE state='claimed' "
            "LIMIT 10").fetchall(), samples=2000))

    def insert_claim(i):
        cur.execute(
            "INSERT INTO claims VALUES (?, ?, 'claimed', NULL) "
            "ON CONFLICT(key) DO NOTHING",
            (f"u:new{i}", f"owner{i}"))
    report("atomic insert-if-absent (claim)", time_op(insert_claim))
    conn.commit()

    def insert_conflict(i):
        cur.execute(
            "INSERT INTO claims VALUES (?, ?, 'claimed', NULL) "
            "ON CONFLICT(key) DO NOTHING",
            (f"u:user{i % DATASET}", "attacker"))
    report("insert conflict (claim loser)", time_op(insert_conflict))
    conn.commit()

    def update_release(i):
        cur.execute(
            "UPDATE claims SET state='tombstone', expiry=? "
            "WHERE key=? AND owner=?",
            (time.time() + 3600, f"u:new{i}", f"owner{i}"))
    report("update release->tombstone", time_op(update_release))
    conn.commit()

    def txn_convert(i):
        cur.execute("BEGIN IMMEDIATE")
        cur.execute(
            "INSERT INTO claims VALUES (?, ?, 'claimed', NULL) "
            "ON CONFLICT(key) DO NOTHING",
            (f"u:txn{i}", f"owner{i}"))
        cur.execute(
            "DELETE FROM claims WHERE key=? AND state='reserved'",
            (f"u:txn{i}",))
        cur.execute("COMMIT")
    report("transaction insert+delete", time_op(
        txn_convert, samples=5000))

    def delete_row(i):
        cur.execute("DELETE FROM claims WHERE key=?", (f"u:new{i}",))
    report("delete by PK", time_op(delete_row))
    conn.commit()
    count = conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
    print(f"  final row count: {count:,}")


def store_bench():
    print(f"In-process ShardedUniquenessStore: "
          f"dataset={DATASET:,} claims, samples/op={SAMPLES:,}")
    store = ShardedUniquenessStore(num_shards=64,
                                   bloom_capacity_per_shard=4096)
    start = time.perf_counter()
    for i in range(DATASET):
        assert store.claim("username", f"user{i}", f"owner{i}")
    elapsed = time.perf_counter() - start
    print(f"  load {DATASET:,} claims: {elapsed:.2f}s "
          f"({DATASET / elapsed:,.0f} claims/s)")
    report("check taken (Bloom+exact)", time_op(
        lambda i: store.check_available(
            "username", f"user{i % DATASET}")))
    report("check free (Bloom negative)", time_op(
        lambda i: store.check_available("username", f"free{i}")))
    report("claim new", time_op(
        lambda i: store.claim("username", f"new{i}", f"owner{i}")))
    report("claim loser (taken)", time_op(
        lambda i: store.claim(
            "username", f"user{i % DATASET}", "attacker")))
    token = "benchmark-token-0123456789"
    report("reserve", time_op(
        lambda i: store.reserve("username", f"held{i}", token)))
    report("confirm reservation", time_op(
        lambda i: store.confirm_reservation(
            "username", f"held{i}", token, f"owner{i}")))
    report("public_check email (generic)", time_op(
        lambda i: store.public_check(
            "email", f"user{i}@example.com")))
    print(f"  stats: {store.stats()} "
          f"saturated={store.saturated_shards()}")


def main():
    print("LOCAL MODEL ONLY - not production Redis/Postgres/Kafka "
          "proof.\n")
    sqlite_bench("in-memory", sqlite3.connect(":memory:"))
    print()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "claims.db")
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        sqlite_bench("temp-file WAL", conn)
        conn.close()
        print(f"  db file size: {os.path.getsize(path):,} bytes")
    print()
    store_bench()


if __name__ == "__main__":
    main()
