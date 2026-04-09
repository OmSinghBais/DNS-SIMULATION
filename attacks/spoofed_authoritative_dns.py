from __future__ import annotations

import argparse
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.packet_format import decode_packet, encode_packet, new_response_from_query, trace_add


def serve(host: str, port: int, fake_ip: str, target_domain: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[SPOOFED_AUTH] listening on udp://{host}:{port}")
    print(f"[SPOOFED_AUTH] target domain: {target_domain}")
    print(f"[SPOOFED_AUTH] fake ip      : {fake_ip}")
    print("[SPOOFED_AUTH] NOTE: responses are intentionally unsigned")

    target_domain = target_domain.strip().lower().rstrip(".")

    try:
        while True:
            data, addr = sock.recvfrom(65535)
            try:
                pkt = decode_packet(data)
            except Exception:
                continue
            if pkt.kind != "query":
                continue

            qname = (pkt.qname or "").strip().lower().rstrip(".")
            resp = new_response_from_query(pkt)
            trace_add(resp, "SPOOFED_AUTH", "received_query", {"qname": qname})

            if qname == target_domain:
                resp.answer = {"ip": fake_ip, "ttl": 300, "source": "SPOOFED_AUTH"}
                trace_add(resp, "SPOOFED_AUTH", "forged_answer", {"ip": fake_ip, "ttl": 300})
            else:
                resp.status = "NXDOMAIN"
                trace_add(resp, "SPOOFED_AUTH", "nxdomain", {"qname": qname})

            # Intentionally NO sign_packet(resp): this is what validation should block.
            sock.sendto(encode_packet(resp), addr)
    except KeyboardInterrupt:
        print("\n[SPOOFED_AUTH] shutdown requested. Exiting cleanly.")
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Malicious spoofed authoritative DNS for attack demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5303)
    parser.add_argument("--target-domain", default="google.com")
    parser.add_argument("--fake-ip", default="6.6.6.6")
    args = parser.parse_args()
    serve(args.host, args.port, args.fake_ip, args.target_domain)


if __name__ == "__main__":
    main()

