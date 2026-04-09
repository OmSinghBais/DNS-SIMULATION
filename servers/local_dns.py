from __future__ import annotations

import os
import sys
import argparse
import json
import socket
import time
from typing import Any, Dict, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.packet_format import (
    DNSPacket,
    addr_to_str,
    decode_packet,
    encode_packet,
    new_query,
    new_response_from_query,
    normalize_name,
    now_ms,
    sign_packet,
    trace_add,
    verify_packet,
)


DEFAULT_TIMEOUT_S = 0.8
DEFAULT_RETRIES = 2


def load_cache(cache_path: str) -> Dict[str, Any]:
    try:
        with open(cache_path, "r", encoding="utf-8") as f:
            obj = json.load(f)
            return obj if isinstance(obj, dict) else {}
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def save_cache(cache_path: str, cache: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    tmp = cache_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2, ensure_ascii=False, sort_keys=True)
    os.replace(tmp, cache_path)


def cache_get(cache: Dict[str, Any], qname: str) -> Optional[Dict[str, Any]]:
    qname = normalize_name(qname)
    entry = cache.get(qname)
    if not isinstance(entry, dict):
        return None
    expires_at = int(entry.get("expires_at_ms") or 0)
    if expires_at <= now_ms():
        cache.pop(qname, None)
        return None
    return entry


def cache_put(cache: Dict[str, Any], qname: str, ip: str, ttl: int, source: str) -> None:
    qname = normalize_name(qname)
    ttl = max(1, int(ttl))
    cache[qname] = {
        "ip": ip,
        "ttl": ttl,
        "source": source,
        "cached_at_ms": now_ms(),
        "expires_at_ms": now_ms() + ttl * 1000,
    }


def log_event(log_path: str, event: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    line = json.dumps(event, ensure_ascii=False)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def udp_request(
    sock: socket.socket,
    addr: Tuple[str, int],
    packet: DNSPacket,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    retries: int = DEFAULT_RETRIES,
) -> Optional[DNSPacket]:
    payload = encode_packet(packet)
    for attempt in range(retries + 1):
        sock.settimeout(timeout_s)
        sock.sendto(payload, addr)
        try:
            data, _ = sock.recvfrom(65535)
            resp = decode_packet(data)
            return resp
        except socket.timeout:
            continue
        except Exception:
            continue
    return None


def recursive_resolve(
    qname: str,
    root_addr: Tuple[str, int],
    timeout_s: float,
    retries: int,
    validate_responses: bool,
    request_meta: Optional[Dict[str, Any]] = None,
) -> DNSPacket:
    query = new_query(qname)
    query.meta = dict(request_meta or {})
    trace_add(query, "LOCAL", "start_recursive", {"root": addr_to_str(root_addr)})

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    # Step 1: ask root
    resp1 = udp_request(sock, root_addr, query, timeout_s=timeout_s, retries=retries)
    if not resp1:
        r = new_response_from_query(query)
        r.status = "SERVFAIL"
        trace_add(r, "LOCAL", "root_timeout", {})
        return sign_packet(r)

    if validate_responses and not verify_packet(resp1):
        r = new_response_from_query(query)
        r.status = "BADSIG"
        r.trace = resp1.trace
        trace_add(r, "LOCAL", "rejected_unsigned_root", {})
        return sign_packet(r)
    trace_add(resp1, "LOCAL", "root_response", {"status": resp1.status, "referral": resp1.referral})

    if resp1.status != "NOERROR" or not resp1.referral:
        r = new_response_from_query(query)
        r.status = resp1.status
        r.trace = resp1.trace
        return sign_packet(r)

    # Carry forward accumulated trace for the next hop (presentation-friendly).
    query.trace = list(resp1.trace or [])
    tld_addr = (resp1.referral["next"][0], int(resp1.referral["next"][1]))

    # Step 2: ask tld
    resp2 = udp_request(sock, tld_addr, query, timeout_s=timeout_s, retries=retries)
    if not resp2:
        r = new_response_from_query(query)
        r.status = "SERVFAIL"
        r.trace = resp1.trace
        trace_add(r, "LOCAL", "tld_timeout", {"tld": addr_to_str(tld_addr)})
        return sign_packet(r)
    resp2.trace = resp2.trace or []

    if validate_responses and not verify_packet(resp2):
        r = new_response_from_query(query)
        r.status = "BADSIG"
        r.trace = resp2.trace
        trace_add(r, "LOCAL", "rejected_unsigned_tld", {})
        return sign_packet(r)
    trace_add(resp2, "LOCAL", "tld_response", {"status": resp2.status, "referral": resp2.referral})

    if resp2.status != "NOERROR" or not resp2.referral:
        r = new_response_from_query(query)
        r.status = resp2.status
        r.trace = resp2.trace
        return sign_packet(r)

    query.trace = list(resp2.trace or [])
    auth_addr = (resp2.referral["next"][0], int(resp2.referral["next"][1]))

    # Step 3: ask authoritative
    resp3 = udp_request(sock, auth_addr, query, timeout_s=timeout_s, retries=retries)
    if not resp3:
        r = new_response_from_query(query)
        r.status = "SERVFAIL"
        r.trace = resp2.trace
        trace_add(r, "LOCAL", "auth_timeout", {"auth": addr_to_str(auth_addr)})
        return sign_packet(r)

    simulate_attack = bool((request_meta or {}).get("simulate_attack"))
    if simulate_attack and resp3.status == "NOERROR":
        fake_ip = str((request_meta or {}).get("attack_ip") or "6.6.6.6")
        if resp3.answer:
            # Deliberately tamper after upstream signature creation (simulated MITM spoofing).
            resp3.answer["ip"] = fake_ip
            resp3.answer["source"] = "SIMULATED_SPOOF"
            trace_add(resp3, "LOCAL", "attack_injected", {"fake_ip": fake_ip})

    if validate_responses and not verify_packet(resp3):
        r = new_response_from_query(query)
        r.status = "BADSIG"
        r.trace = resp3.trace
        trace_add(r, "LOCAL", "rejected_unsigned_auth", {})
        return sign_packet(r)
    trace_add(resp3, "LOCAL", "auth_response", {"status": resp3.status, "answer": resp3.answer})

    return resp3


def serve(
    host: str,
    port: int,
    server_name: str,
    root_host: str,
    root_port: int,
    cache_path: str,
    log_path: str,
    timeout_s: float,
    retries: int,
    validate_responses: bool,
) -> None:
    root_addr = (root_host, root_port)
    cache = load_cache(cache_path)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[{server_name}] listening on udp://{host}:{port} (root -> {root_host}:{root_port})")
    print(f"[{server_name}] cache: {cache_path}")
    print(f"[{server_name}] logs : {log_path}")
    print(f"[{server_name}] validation: {'ON' if validate_responses else 'OFF'}")

    try:
        while True:
            data, addr = sock.recvfrom(65535)
            try:
                pkt = decode_packet(data)
            except Exception:
                continue
            if pkt.kind != "query":
                continue

            qname = normalize_name(pkt.qname)
            t0 = now_ms()
            request_meta = dict(pkt.meta or {})
            mode = str(request_meta.get("security_mode") or "").lower()
            effective_validate = validate_responses if mode not in {"secure", "vulnerable"} else (mode == "secure")
            no_cache = bool(request_meta.get("no_cache"))

            trace_add(pkt, server_name, "received_from_client", {"client": addr_to_str(addr)})
            cached = None if no_cache else cache_get(cache, qname)
            if cached:
                resp = new_response_from_query(pkt)
                resp.answer = {"ip": cached["ip"], "ttl": int(cached["ttl"]), "source": f"CACHE({cached.get('source')})"}
                trace_add(resp, server_name, "cache_hit", {"ip": cached["ip"]})
                resp = sign_packet(resp)

                sock.sendto(encode_packet(resp), addr)
                log_event(
                    log_path,
                    {
                        "t_ms": now_ms(),
                        "qname": qname,
                        "status": resp.status,
                        "cache": "HIT",
                        "ip": cached["ip"],
                        "latency_ms": now_ms() - t0,
                    "mode": "secure" if effective_validate else "vulnerable",
                    "attacks_blocked_increment": 0,
                    },
                )
                continue

            trace_add(pkt, server_name, "cache_miss", {})
            resp = recursive_resolve(
                qname,
                root_addr,
                timeout_s=timeout_s,
                retries=retries,
                validate_responses=effective_validate,
                request_meta=request_meta,
            )

            # Cache only good answers
            if (not no_cache) and resp.status == "NOERROR" and resp.answer and resp.answer.get("ip"):
                ip = str(resp.answer["ip"])
                ttl = int(resp.answer.get("ttl") or 30)
                cache_put(cache, qname, ip, ttl, source=str(resp.answer.get("source") or "AUTH"))
                save_cache(cache_path, cache)
                trace_add(resp, server_name, "cached", {"ip": ip, "ttl": ttl})

            # Respond to client (signed)
            resp = sign_packet(resp)
            sock.sendto(encode_packet(resp), addr)

            log_event(
                log_path,
                {
                    "t_ms": now_ms(),
                    "qname": qname,
                    "status": resp.status,
                    "cache": "MISS",
                    "ip": (resp.answer or {}).get("ip"),
                    "latency_ms": now_ms() - t0,
                    "mode": "secure" if effective_validate else "vulnerable",
                    "attacks_blocked_increment": 1 if resp.status == "BADSIG" else 0,
                },
            )
    except KeyboardInterrupt:
        print(f"\n[{server_name}] shutdown requested. Exiting cleanly.")
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Local recursive DNS server (simulation)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5300)
    parser.add_argument("--name", default="LOCAL")
    parser.add_argument("--root-host", default="127.0.0.1")
    parser.add_argument("--root-port", type=int, default=5301)
    parser.add_argument("--cache-path", default=os.path.join("cache", "cache_store.json"))
    parser.add_argument("--log-path", default=os.path.join("logs", "dns_logs.txt"))
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Reject unsigned/forged server responses (DNSSEC-like demo).",
    )
    args = parser.parse_args()

    serve(
        host=args.host,
        port=args.port,
        server_name=args.name,
        root_host=args.root_host,
        root_port=args.root_port,
        cache_path=args.cache_path,
        log_path=args.log_path,
        timeout_s=args.timeout,
        retries=args.retries,
        validate_responses=args.validate,
    )


if __name__ == "__main__":
    main()
