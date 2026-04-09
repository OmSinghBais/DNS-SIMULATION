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
    get_zone,
    new_response_from_query,
    sign_packet,
    trace_add,
)


def build_zone_delegations(auth_addr: Tuple[str, int]) -> Dict[str, Tuple[str, int]]:
    # Zones delegated to authoritative server(s)
    return {
        "google.com": auth_addr,
        "openai.com": auth_addr,
        "example.org": auth_addr,
        "om.local": auth_addr,
        "project.ai": auth_addr,
    }


def handle_query(packet: DNSPacket, server_name: str, delegations: Dict[str, Tuple[str, int]]) -> DNSPacket:
    latency_ms = int((packet.meta or {}).get("latency_ms") or 0)
    if latency_ms > 0:
        time.sleep(latency_ms / 1000.0)
    trace_add(packet, server_name, "received_query", {"qname": packet.qname})
    resp = new_response_from_query(packet)

    zone = get_zone(packet.qname)
    next_addr = delegations.get(zone)
    if not next_addr:
        # Dynamic fallback: delegate unknown zones to authoritative fallback resolver.
        if zone and "." in zone:
            next_addr = next(iter(delegations.values()))
            trace_add(resp, server_name, "dynamic_zone_referral", {"zone": zone, "mode": "fallback"})
        else:
            resp.status = "NXDOMAIN"
            trace_add(resp, server_name, "no_delegation", {"zone": zone})
            return sign_packet(resp)

    resp.referral = {"next": [next_addr[0], next_addr[1]], "zone": zone}
    trace_add(resp, server_name, "referral", {"zone": zone, "next": f"{next_addr[0]}:{next_addr[1]}"})
    return sign_packet(resp)


def serve(host: str, port: int, server_name: str, auth_host: str, auth_port: int) -> None:
    delegations = build_zone_delegations((auth_host, auth_port))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[{server_name}] listening on udp://{host}:{port} (auth -> {auth_host}:{auth_port})")

    try:
        while True:
            data, addr = sock.recvfrom(65535)
            try:
                pkt = decode_packet(data)
            except Exception:
                continue
            if pkt.kind != "query":
                continue

            resp = handle_query(pkt, server_name, delegations)
            sock.sendto(encode_packet(resp), addr)
    except KeyboardInterrupt:
        print(f"\n[{server_name}] shutdown requested. Exiting cleanly.")
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="TLD DNS server (simulation)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5302)
    parser.add_argument("--name", default="TLD")
    parser.add_argument("--auth-host", default="127.0.0.1")
    parser.add_argument("--auth-port", type=int, default=5303)
    args = parser.parse_args()
    serve(args.host, args.port, args.name, args.auth_host, args.auth_port)


if __name__ == "__main__":
    main()
