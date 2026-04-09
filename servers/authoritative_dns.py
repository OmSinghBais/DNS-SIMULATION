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
    new_response_from_query,
    normalize_name,
    sign_packet,
    trace_add,
    verify_packet,
)


def build_zone_records() -> Dict[str, Dict[str, object]]:
    # Demo records (authoritative truth for zones)
    return {
        "google.com": {"ip": "142.250.183.14", "ttl": 30},
        "openai.com": {"ip": "104.18.12.123", "ttl": 30},
        "example.org": {"ip": "93.184.216.34", "ttl": 60},
        "om.local": {"ip": "192.168.1.10", "ttl": 20},
        "project.ai": {"ip": "10.0.0.5", "ttl": 20},
    }


def web_resolve_ipv4(qname: str) -> str:
    """
    Resolve using the host OS resolver (internet/web-backed).
    """
    return socket.gethostbyname(qname)


def handle_query(packet: DNSPacket, server_name: str, records: Dict[str, Dict[str, object]]) -> DNSPacket:
    latency_ms = int((packet.meta or {}).get("latency_ms") or 0)
    if latency_ms > 0:
        time.sleep(latency_ms / 1000.0)
    trace_add(packet, server_name, "received_query", {"qname": packet.qname, "qtype": packet.qtype})
    resp = new_response_from_query(packet)

    qname = normalize_name(packet.qname)
    rec = records.get(qname)
    if rec:
        resp.answer = {"ip": rec["ip"], "ttl": int(rec["ttl"]), "source": server_name}
        trace_add(resp, server_name, "answered_static", {"ip": rec["ip"], "ttl": int(rec["ttl"])})
        return sign_packet(resp)

    # Fallback to real-world DNS resolution for broader coverage.
    try:
        ip = web_resolve_ipv4(qname)
        resp.answer = {"ip": ip, "ttl": 60, "source": f"{server_name}_WEB"}
        trace_add(resp, server_name, "answered_web_fallback", {"ip": ip, "ttl": 60})
    except Exception:
        resp.status = "NXDOMAIN"
        trace_add(resp, server_name, "nxdomain", {"qname": qname})
    return sign_packet(resp)


def serve(host: str, port: int, server_name: str) -> None:
    records = build_zone_records()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[{server_name}] listening on udp://{host}:{port}")

    try:
        while True:
            data, addr = sock.recvfrom(65535)
            try:
                pkt = decode_packet(data)
            except Exception:
                continue

            # For demo security: accept unsigned queries, but only send signed responses.
            if pkt.kind != "query":
                continue

            resp = handle_query(pkt, server_name, records)
            sock.sendto(encode_packet(resp), addr)
    except KeyboardInterrupt:
        print(f"\n[{server_name}] shutdown requested. Exiting cleanly.")
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Authoritative DNS server (simulation)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5303)
    parser.add_argument("--name", default="AUTH")
    args = parser.parse_args()
    serve(args.host, args.port, args.name)


if __name__ == "__main__":
    main()
