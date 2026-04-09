from __future__ import annotations

import os
import sys
import argparse
import difflib
import re
import socket
from urllib.parse import urlparse
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.packet_format import decode_packet, encode_packet, new_query, now_ms, verify_packet


DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
DOMAIN_IN_TEXT_RE = re.compile(
    r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})",
    re.IGNORECASE,
)

COMMON_DOMAINS = [
    "google.com",
    "openai.com",
    "example.org",
    "github.com",
    "wikipedia.org",
    "mail.google.com",
    "rcoem.in",
]


def color(text: str, c: str) -> str:
    if not sys.stdout.isatty():
        return text
    colors = {
        "red": "\033[31m",
        "green": "\033[32m",
        "yellow": "\033[33m",
        "blue": "\033[34m",
        "magenta": "\033[35m",
        "cyan": "\033[36m",
        "gray": "\033[90m",
        "reset": "\033[0m",
    }
    return f"{colors.get(c,'')}{text}{colors['reset']}"


def print_trace(trace) -> None:
    if not trace:
        return
    print(color("Trace:", "cyan"))
    for i, hop in enumerate(trace, start=1):
        hop_name = hop.get("hop", "?")
        event = hop.get("event", "?")
        meta = hop.get("meta", {})
        print(f"  {color(f'{i:02d}', 'gray')} {color(hop_name, 'magenta')} -> {event} {color(str(meta), 'gray')}")


def print_query_flow(resp_status: str, trace: List[Dict[str, object]]) -> None:
    hops = ["CLIENT"]
    for item in trace or []:
        hop = str(item.get("hop", "")).upper()
        if hop in {"LOCAL", "ROOT", "TLD", "AUTH", "SPOOFED_AUTH"} and (not hops or hops[-1] != hop):
            hops.append(hop)
    hops.append("RESPONSE")
    arrow = " -> ".join(hops)

    marker = "✅"
    if resp_status == "BADSIG":
        marker = "⚠️"
    elif resp_status != "NOERROR":
        marker = "❌"
    print(f"{marker} Flow: {arrow}")


def print_dashboard(metrics: Dict[str, float]) -> None:
    print(
        color(
            (
                f"[Dashboard] Total={int(metrics['total'])} | "
                f"HitRate={metrics['hit_rate']:.2f}% | "
                f"AvgLatency={metrics['avg_latency']:.2f}ms | "
                f"⚠️ Attacks Blocked={int(metrics['blocked'])}"
            ),
            "blue",
        )
    )


def is_valid_domain(domain: str) -> bool:
    return bool(DOMAIN_RE.match((domain or "").strip()))


def sanitize_query_input(raw: str) -> Tuple[str, bool]:
    """
    Convert pasted URL/path-ish input into a hostname.
    Returns: (hostname_or_raw, changed_flag)
    """
    original = (raw or "").strip()
    if not original:
        return "", False

    q = original
    changed = False

    # Remove prompt-like prefixes users may paste.
    lowered = q.lower()
    if lowered.startswith("dns>"):
        q = q[4:].strip()
        changed = True
    elif lowered.startswith(">"):
        q = q[1:].strip()
        changed = True

    # Parse full URLs like https://mail.google.com/mail/u/0
    if "://" in q:
        parsed = urlparse(q)
        host = parsed.hostname or ""
        if host:
            q = host
            changed = True

    # Strip path/query/hash if user pasted host/path form.
    if "/" in q:
        q = q.split("/", 1)[0]
        changed = True
    if "?" in q:
        q = q.split("?", 1)[0]
        changed = True
    if "#" in q:
        q = q.split("#", 1)[0]
        changed = True

    # Remove common accidental wrappers/punctuation.
    cleaned = q.strip().strip("[](){}<>\"'`").rstrip(".,;:")
    if cleaned != q:
        changed = True
    q = cleaned

    # If still not a valid domain, try extracting one embedded in text.
    if not is_valid_domain(q):
        m = DOMAIN_IN_TEXT_RE.search(q)
        if m:
            q = m.group(1)
            changed = True

    return q, changed


def suggest_domain(domain: str) -> Optional[str]:
    m = difflib.get_close_matches(domain.lower(), COMMON_DOMAINS, n=1, cutoff=0.75)
    return m[0] if m else None


def query(
    local_addr: Tuple[str, int],
    qname: str,
    timeout_s: float = 1.2,
    rd: bool = True,
    meta: Optional[Dict[str, object]] = None,
):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)

    pkt = new_query(qname, recursion_desired=rd)
    pkt.meta = dict(meta or {})
    t0 = now_ms()
    sock.sendto(encode_packet(pkt), local_addr)
    data, _ = sock.recvfrom(65535)
    resp = decode_packet(data)
    latency = now_ms() - t0
    return resp, latency


def do_query(
    local_addr: Tuple[str, int],
    qname: str,
    timeout_s: float,
    request_meta: Dict[str, object],
    metrics: Dict[str, float],
) -> None:
    try:
        resp, latency = query(local_addr, qname, timeout_s=timeout_s, meta=request_meta)
    except socket.timeout:
        print(color("❌ Timeout waiting for response.", "red"))
        return
    except Exception as e:
        print(color(f"❌ Error: {e}", "red"))
        return

    sig_ok = verify_packet(resp)
    status_color = "green" if resp.status == "NOERROR" else "red"
    print(color(f"Status: {resp.status}", status_color), f"({latency} ms)  sig={color('OK' if sig_ok else 'BAD', 'yellow' if sig_ok else 'red')}")
    if resp.answer:
        print(color("Answer:", "cyan"), resp.answer)

    print_query_flow(resp.status, resp.trace or [])
    print_trace(resp.trace)

    metrics["total"] += 1
    metrics["latencies"].append(latency)
    if resp.status == "BADSIG":
        metrics["blocked"] += 1
    cache_hit = any(str(h.get("event")) == "cache_hit" for h in (resp.trace or []))
    if cache_hit:
        metrics["hits"] += 1
    metrics["hit_rate"] = (metrics["hits"] / metrics["total"]) * 100.0 if metrics["total"] else 0.0
    metrics["avg_latency"] = sum(metrics["latencies"]) / len(metrics["latencies"]) if metrics["latencies"] else 0.0
    print_dashboard(metrics)
    print()


def do_compare_query(local_addr: Tuple[str, int], qname: str, timeout_s: float, base_meta: Dict[str, object]) -> None:
    vuln_meta = dict(base_meta)
    vuln_meta["security_mode"] = "vulnerable"
    vuln_meta["simulate_attack"] = True
    vuln_meta["no_cache"] = True
    secure_meta = dict(base_meta)
    secure_meta["security_mode"] = "secure"
    secure_meta["simulate_attack"] = True
    secure_meta["no_cache"] = True

    latency_ms = int(base_meta.get("latency_ms") or 0)
    # 3 upstream hops + safety margin for compare-mode stability.
    effective_timeout = max(timeout_s, (latency_ms * 3) / 1000.0 + 1.0)

    v_resp = None
    s_resp = None
    v_err = None
    s_err = None
    try:
        v_resp, _ = query(local_addr, qname, timeout_s=effective_timeout, meta=vuln_meta)
    except socket.timeout:
        v_err = "TIMEOUT"
    except Exception:
        v_err = "ERROR"

    try:
        s_resp, _ = query(local_addr, qname, timeout_s=effective_timeout, meta=secure_meta)
    except socket.timeout:
        s_err = "TIMEOUT"
    except Exception:
        s_err = "ERROR"

    if v_resp is not None:
        v_cell = (v_resp.answer or {}).get("ip") if v_resp.status == "NOERROR" else v_resp.status
        v_mark = "❌" if v_resp.status == "NOERROR" else "✅"
    else:
        v_cell = v_err or "ERROR"
        v_mark = "❌"

    if s_resp is not None:
        s_cell = (s_resp.answer or {}).get("ip") if s_resp.status == "NOERROR" else s_resp.status
        s_mark = "✅" if s_resp.status != "NOERROR" else "❌"
    else:
        s_cell = s_err or "ERROR"
        s_mark = "❌"

    print("VULNERABLE\t\tSECURE")
    print(f"{v_cell} {v_mark}\t\t{s_cell} {s_mark}")
    print()


def interactive(
    local_host: str,
    local_port: int,
    timeout_s: float,
    secure: bool,
    no_cache: bool,
    simulate_attack: bool,
    latency_ms: int,
    compare_mode: bool,
) -> None:
    local_addr = (local_host, local_port)
    mode = "secure" if secure else "vulnerable"
    print(color("DNS Simulation Client", "cyan"))
    print(f"Local DNS: udp://{local_host}:{local_port}")
    print(color(f"{'SECURE MODE ENABLED' if secure else 'VULNERABLE MODE ENABLED'}", "yellow"))
    print("Type a domain (e.g. google.com). Type 'exit' to quit.\n")
    print(color("Commands: /mode secure|vulnerable, /compare on|off", "gray"))
    metrics: Dict[str, float] = {"total": 0.0, "hits": 0.0, "hit_rate": 0.0, "avg_latency": 0.0, "blocked": 0.0, "latencies": []}

    while True:
        try:
            qname = input(color("dns> ", "green")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not qname:
            continue
        if qname.lower() in {"exit", "quit"}:
            return
        if qname.lower().startswith("/mode "):
            mode_val = qname.split(" ", 1)[1].strip().lower()
            if mode_val in {"secure", "vulnerable"}:
                mode = mode_val
                print(color(f"{'SECURE MODE ENABLED' if mode == 'secure' else 'VULNERABLE MODE ENABLED'}", "yellow"))
            continue
        if qname.lower().startswith("/compare "):
            val = qname.split(" ", 1)[1].strip().lower()
            compare_mode = val in {"on", "true", "1", "yes"}
            print(color(f"Compare mode {'ON' if compare_mode else 'OFF'}", "yellow"))
            continue

        normalized, changed = sanitize_query_input(qname)
        if not normalized or not is_valid_domain(normalized):
            print(color("Invalid domain. Please enter a valid domain like google.com", "red"))
            suggestion = suggest_domain(normalized or qname)
            if suggestion:
                print(color(f"Did you mean {suggestion}?", "yellow"))
            continue
        if changed:
            print(color(f"Normalized input -> {normalized}", "gray"))
        qname = normalized

        base_meta: Dict[str, object] = {
            "security_mode": mode,
            "no_cache": bool(no_cache),
            "simulate_attack": bool(simulate_attack),
            "latency_ms": int(latency_ms),
        }
        if compare_mode:
            do_compare_query(local_addr, qname, timeout_s, base_meta)
            continue
        do_query(local_addr, qname, timeout_s, base_meta, metrics)


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS simulation client")
    parser.add_argument("--host", default="127.0.0.1", help="Local DNS host")
    parser.add_argument("--port", type=int, default=5300, help="Local DNS port")
    parser.add_argument("--timeout", type=float, default=1.2)
    parser.add_argument("--secure", action="store_true", help="Start client in secure mode")
    parser.add_argument("--no-cache", action="store_true", help="Bypass cache for each query")
    parser.add_argument("--simulate-attack", action="store_true", help="Inject simulated MITM tampering")
    parser.add_argument("--latency", type=int, default=0, help="Inject per-hop network latency in ms")
    parser.add_argument("--compare-mode", action="store_true", help="Run vulnerable vs secure side-by-side")
    args = parser.parse_args()
    interactive(
        args.host,
        args.port,
        args.timeout,
        secure=args.secure,
        no_cache=args.no_cache,
        simulate_attack=args.simulate_attack,
        latency_ms=args.latency,
        compare_mode=args.compare_mode,
    )


if __name__ == "__main__":
    main()
