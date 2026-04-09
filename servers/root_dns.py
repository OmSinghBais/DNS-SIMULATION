from __future__ import annotations

import os
import sys
import argparse
import socket
import time
from typing import Dict, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.packet_format import (
    DNSPacket,
    decode_packet,
    encode_packet,
    get_tld,
    new_response_from_query,
    sign_packet,
    trace_add,
)


def build_tld_map(tld_addr: Tuple[str, int]) -> Dict[str, Tuple[str, int]]:
    # Demo: all TLDs delegate to the same TLD server instance.
    return {
        "com": tld_addr,
        "org": tld_addr,
        "local": tld_addr,
        "ai": tld_addr,
    }


def handle_query(packet: DNSPacket, server_name: str, tld_map: Dict[str, Tuple[str, int]]) -> DNSPacket:
    latency_ms = int((packet.meta or {}).get("latency_ms") or 0)
    if latency_ms > 0:
        time.sleep(latency_ms / 1000.0)
    trace_add(packet, server_name, "received_query", {"qname": packet.qname})
    resp = new_response_from_query(packet)

    tld = get_tld(packet.qname)
    next_addr = tld_map.get(tld)
    if not next_addr:
        # Dynamic fallback: forward unknown-but-valid TLDs to the TLD server.
        # This enables broad domain coverage when authoritative layer uses web DNS fallback.
        if tld and tld.isalpha():
            next_addr = next(iter(tld_map.values()))
            trace_add(resp, server_name, "dynamic_tld_referral", {"tld": tld, "mode": "fallback"})
        else:
            resp.status = "NXDOMAIN"
            trace_add(resp, server_name, "unknown_tld", {"tld": tld})
            return sign_packet(resp)

    resp.referral = {"next": [next_addr[0], next_addr[1]], "zone": tld}
    trace_add(resp, server_name, "referral", {"tld": tld, "next": f"{next_addr[0]}:{next_addr[1]}"})
    return sign_packet(resp)


def serve(host: str, port: int, server_name: str, tld_host: str, tld_port: int) -> None:
    tld_map = build_tld_map((tld_host, tld_port))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[{server_name}] listening on udp://{host}:{port} (tld -> {tld_host}:{tld_port})")

    try:
        while True:
            data, addr = sock.recvfrom(65535)
            try:
                pkt = decode_packet(data)
            except Exception:
                continue
            if pkt.kind != "query":
                continue

            resp = handle_query(pkt, server_name, tld_map)
            sock.sendto(encode_packet(resp), addr)
    except KeyboardInterrupt:
        print(f"\n[{server_name}] shutdown requested. Exiting cleanly.")
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Root DNS server (simulation)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5301)
    parser.add_argument("--name", default="ROOT")
    parser.add_argument("--tld-host", default="127.0.0.1")
    parser.add_argument("--tld-port", type=int, default=5302)
    args = parser.parse_args()
    serve(args.host, args.port, args.name, args.tld_host, args.tld_port)


if __name__ == "__main__":
    main()
