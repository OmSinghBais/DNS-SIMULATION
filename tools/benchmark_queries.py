from __future__ import annotations

import argparse
import socket
import sys
from typing import List, Tuple

sys.path.insert(0, ".")

from utils.packet_format import decode_packet, encode_packet, new_query, now_ms  # noqa: E402


DEFAULT_DOMAINS = [
    "google.com",
    "openai.com",
    "example.org",
    "github.com",
    "wikipedia.org",
]


def run_query(addr: Tuple[str, int], domain: str, timeout: float = 2.0) -> Tuple[str, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    pkt = new_query(domain)
    t0 = now_ms()
    sock.sendto(encode_packet(pkt), addr)
    data, _ = sock.recvfrom(65535)
    latency = now_ms() - t0
    resp = decode_packet(data)
    return resp.status, latency


def avg(xs: List[int]) -> float:
    return round(sum(xs) / len(xs), 2) if xs else 0.0


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark cache miss vs hit latency in DNS simulator")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5300)
    parser.add_argument("--domains", nargs="*", default=DEFAULT_DOMAINS)
    parser.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()

    addr = (args.host, args.port)
    print("=== DNS Benchmark (miss vs hit) ===")
    print(f"Target local DNS: udp://{args.host}:{args.port}")

    miss_lat: List[int] = []
    hit_lat: List[int] = []

    print("\nRound 1 (expected MISS):")
    for d in args.domains:
        status, lat = run_query(addr, d, timeout=args.timeout)
        miss_lat.append(lat)
        print(f"- {d:<20} status={status:<8} latency={lat}ms")

    print("\nRound 2 (expected HIT):")
    for d in args.domains:
        status, lat = run_query(addr, d, timeout=args.timeout)
        hit_lat.append(lat)
        print(f"- {d:<20} status={status:<8} latency={lat}ms")

    miss_avg = avg(miss_lat)
    hit_avg = avg(hit_lat)
    gain = round(((miss_avg - hit_avg) / miss_avg) * 100.0, 2) if miss_avg else 0.0
    print("\nSummary:")
    print(f"- Avg miss latency: {miss_avg}ms")
    print(f"- Avg hit latency : {hit_avg}ms")
    print(f"- Cache gain      : {gain}% faster")


if __name__ == "__main__":
    main()

