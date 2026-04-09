from __future__ import annotations

import hmac
import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_SHARED_SECRET = os.environ.get("DNS_SIM_SHARED_SECRET", "dns-sim-shared-secret")


class PacketError(ValueError):
    pass


@dataclass
class DNSPacket:
    """
    JSON-over-UDP message format (human-readable).

    This is intentionally NOT RFC-1035 binary DNS. For a CN project/demo this trades
    wire-compatibility for clarity, traceability, and debuggability.
    """

    id: str
    kind: str  # "query" | "response"
    qname: str
    qtype: str = "A"
    recursion_desired: bool = True
    recursion_available: bool = True
    status: str = "NOERROR"  # for responses
    answer: Optional[Dict[str, Any]] = None  # {"ip": "...", "ttl": 30, "source": "..."}
    referral: Optional[Dict[str, Any]] = None  # {"next": ["127.0.0.1", 5302], "zone": "com"}
    trace: List[Dict[str, Any]] = None
    meta: Optional[Dict[str, Any]] = None
    sent_at_ms: int = 0
    signature: Optional[str] = None  # hex hmac of payload (without signature)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if d["trace"] is None:
            d["trace"] = []
        return d


def new_query(qname: str, qtype: str = "A", recursion_desired: bool = True) -> DNSPacket:
    return DNSPacket(
        id=str(uuid.uuid4()),
        kind="query",
        qname=normalize_name(qname),
        qtype=qtype.upper(),
        recursion_desired=recursion_desired,
        recursion_available=True,
        status="NOERROR",
        answer=None,
        referral=None,
        trace=[],
        sent_at_ms=now_ms(),
        meta={},
        signature=None,
    )


def new_response_from_query(query: DNSPacket) -> DNSPacket:
    return DNSPacket(
        id=query.id,
        kind="response",
        qname=query.qname,
        qtype=query.qtype,
        recursion_desired=query.recursion_desired,
        recursion_available=True,
        status="NOERROR",
        answer=None,
        referral=None,
        trace=list(query.trace or []),
        sent_at_ms=now_ms(),
        meta=dict(query.meta or {}),
        signature=None,
    )


def normalize_name(name: str) -> str:
    name = (name or "").strip().lower()
    if name.endswith("."):
        name = name[:-1]
    return name


def now_ms() -> int:
    return int(time.time() * 1000)


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_packet(packet: DNSPacket, secret: str = DEFAULT_SHARED_SECRET) -> DNSPacket:
    d = packet.to_dict()
    d["signature"] = None
    mac = hmac.new(secret.encode("utf-8"), _canonical_json(d), hashlib.sha256).hexdigest()
    packet.signature = mac
    return packet


def verify_packet(packet: DNSPacket, secret: str = DEFAULT_SHARED_SECRET) -> bool:
    if not packet.signature:
        return False
    d = packet.to_dict()
    sig = d.get("signature")
    d["signature"] = None
    expected = hmac.new(secret.encode("utf-8"), _canonical_json(d), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def encode_packet(packet: DNSPacket) -> bytes:
    # Keep payload small enough for UDP demo; trace is still useful but bounded by design.
    d = packet.to_dict()
    raw = json.dumps(d, ensure_ascii=False).encode("utf-8")
    if len(raw) > 60_000:
        raise PacketError(f"packet too large ({len(raw)} bytes)")
    return raw


def decode_packet(data: bytes) -> DNSPacket:
    try:
        obj = json.loads(data.decode("utf-8"))
    except Exception as e:
        raise PacketError("invalid JSON packet") from e

    if not isinstance(obj, dict):
        raise PacketError("packet must be a JSON object")

    required = ["id", "kind", "qname"]
    for k in required:
        if k not in obj:
            raise PacketError(f"missing field: {k}")

    return DNSPacket(
        id=str(obj.get("id")),
        kind=str(obj.get("kind")),
        qname=normalize_name(str(obj.get("qname"))),
        qtype=str(obj.get("qtype", "A")).upper(),
        recursion_desired=bool(obj.get("recursion_desired", True)),
        recursion_available=bool(obj.get("recursion_available", True)),
        status=str(obj.get("status", "NOERROR")),
        answer=obj.get("answer"),
        referral=obj.get("referral"),
        trace=list(obj.get("trace") or []),
        meta=dict(obj.get("meta") or {}),
        sent_at_ms=int(obj.get("sent_at_ms") or 0),
        signature=obj.get("signature"),
    )


def trace_add(packet: DNSPacket, hop: str, event: str, meta: Optional[Dict[str, Any]] = None) -> None:
    if packet.trace is None:
        packet.trace = []
    packet.trace.append(
        {
            "t_ms": now_ms(),
            "hop": hop,
            "event": event,
            "meta": meta or {},
        }
    )


def get_tld(qname: str) -> str:
    parts = normalize_name(qname).split(".")
    return parts[-1] if len(parts) >= 2 else ""


def get_zone(qname: str) -> str:
    parts = normalize_name(qname).split(".")
    if len(parts) < 2:
        return normalize_name(qname)
    return ".".join(parts[-2:])


def addr_to_str(addr: Tuple[str, int]) -> str:
    host, port = addr
    return f"{host}:{port}"
