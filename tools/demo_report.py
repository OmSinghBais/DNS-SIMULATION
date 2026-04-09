from __future__ import annotations

import argparse
import json
import os
import statistics
import time
from collections import Counter
from typing import Any, Dict, List


def load_jsonl(path: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except Exception:
                continue
    return rows


def load_cache(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def pct(a: int, b: int) -> float:
    return round((a / b) * 100.0, 2) if b else 0.0


def ms_stats(latencies: List[int]) -> Dict[str, float]:
    if not latencies:
        return {"avg": 0.0, "p50": 0.0, "p95": 0.0}
    ordered = sorted(latencies)
    return {
        "avg": round(float(statistics.mean(ordered)), 2),
        "p50": round(float(ordered[int(0.50 * (len(ordered) - 1))]), 2),
        "p95": round(float(ordered[int(0.95 * (len(ordered) - 1))]), 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate analytics report from DNS simulation logs")
    parser.add_argument("--log-path", default=os.path.join("logs", "dns_logs.txt"))
    parser.add_argument("--cache-path", default=os.path.join("cache", "cache_store.json"))
    parser.add_argument("--top", type=int, default=5, help="Top N domains to show")
    args = parser.parse_args()

    logs = load_jsonl(args.log_path)
    cache = load_cache(args.cache_path)
    now_ms = int(time.time() * 1000)

    total = len(logs)
    hits = sum(1 for r in logs if r.get("cache") == "HIT")
    misses = sum(1 for r in logs if r.get("cache") == "MISS")
    noerror = sum(1 for r in logs if r.get("status") == "NOERROR")
    nxdomain = sum(1 for r in logs if r.get("status") == "NXDOMAIN")
    badsig = sum(1 for r in logs if r.get("status") == "BADSIG")
    servfail = sum(1 for r in logs if r.get("status") == "SERVFAIL")

    lat_all = [int(r.get("latency_ms", 0)) for r in logs if isinstance(r.get("latency_ms"), (int, float))]
    lat_hit = [int(r.get("latency_ms", 0)) for r in logs if r.get("cache") == "HIT"]
    lat_miss = [int(r.get("latency_ms", 0)) for r in logs if r.get("cache") == "MISS"]
    s_all = ms_stats(lat_all)
    s_hit = ms_stats(lat_hit)
    s_miss = ms_stats(lat_miss)

    domains = Counter(str(r.get("qname", "")).strip() for r in logs if r.get("qname"))
    active_cache_entries = 0
    for _, entry in cache.items():
        if isinstance(entry, dict) and int(entry.get("expires_at_ms", 0)) > now_ms:
            active_cache_entries += 1

    print("\n=== DNS Simulation Report ===")
    print(f"Log file         : {args.log_path}")
    print(f"Cache file       : {args.cache_path}")
    print(f"Total queries    : {total}")
    print(f"Success (NOERROR): {noerror} ({pct(noerror, total)}%)")
    print(f"NXDOMAIN         : {nxdomain} ({pct(nxdomain, total)}%)")
    print(f"BADSIG           : {badsig} ({pct(badsig, total)}%)")
    print(f"SERVFAIL         : {servfail} ({pct(servfail, total)}%)")
    print(f"Cache HIT/MISS   : {hits}/{misses} (hit ratio {pct(hits, total)}%)")
    print(
        "Latency ms       : "
        f"avg={s_all['avg']} p50={s_all['p50']} p95={s_all['p95']} "
        f"(hit_avg={s_hit['avg']}, miss_avg={s_miss['avg']})"
    )
    print(f"Cache entries    : {len(cache)} total, {active_cache_entries} non-expired")

    print(f"\nTop {args.top} queried domains:")
    for domain, count in domains.most_common(args.top):
        print(f"- {domain}: {count}")

    # Show quick improvement metric if both hit/miss data exists.
    if s_hit["avg"] > 0 and s_miss["avg"] > 0:
        gain = round(((s_miss["avg"] - s_hit["avg"]) / s_miss["avg"]) * 100.0, 2)
        print(f"\nCache performance gain (avg miss->hit): {gain}% faster")


if __name__ == "__main__":
    main()

