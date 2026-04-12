# 🌐 Local DNS System Simulation

> A **fully working DNS resolution simulator** built in pure Python — runs entirely locally and demonstrates how DNS behaves as a distributed system. Designed for Computer Networks coursework, viva presentations, and security demonstrations.

---

## ✨ Features at a Glance

| Feature | Description |
|---|---|
| 🔁 Hierarchical DNS Resolution | Full Local → Root → TLD → Authoritative resolution chain |
| 💾 TTL-Based Caching | JSON-on-disk cache with real TTL expiry |
| 🔐 DNSSEC-like Security | HMAC-SHA256 signing & verification on every response |
| 🕵️ DNS Spoofing Demo | Simulated MITM attack — spoofed authoritative server |
| ☠️ Cache Poisoning Demo | Observe forged IP persisted in cache (and blocked in secure mode) |
| 📡 UDP Networking | Real `socket`-based UDP communication between all components |
| 🔍 Full Resolution Trace | Every hop is logged with timestamps for each query |
| 📊 Analytics & Reporting | JSONL logs with latency, hit/miss, top domains, p50/p95 |
| 🌍 Real-World Fallback | Unknown domains fall back to actual system DNS lookup |
| ⚡ Benchmark Tool | Quantify cache speedup vs cold-start latency |
| 🎛️ Compare Mode | Side-by-side vulnerable vs secure query for the same domain |
| 🚀 One-Command Launch | `run_demo.py` starts all servers + interactive client |

---

## 🏗️ Architecture

```
Client (UDP)
    │
    ▼
Local DNS Resolver  ──── cache/cache_store.json (TTL cache)
    │                ──── logs/dns_logs.txt (JSONL analytics)
    │
    ├── (cache miss) ──▶ Root DNS  (port 5301)
    │                        │ referral to TLD
    │                    TLD DNS  (port 5302)
    │                        │ referral to AUTH
    │                  Authoritative DNS  (port 5303)
    │                        │ answer (ip + ttl)
    └──◀────────────────────┘ signed response
```

### Resolution Flow (Mermaid)

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Local DNS (recursive + cache)
    participant R as Root DNS
    participant T as TLD DNS
    participant A as Authoritative DNS

    C->>L: UDP Query (qname)
    alt Cache hit
        L-->>C: UDP Response (answer + trace) ✅ FAST
    else Cache miss
        L->>R: Query
        R-->>L: Referral → TLD
        L->>T: Query
        T-->>L: Referral → AUTH
        L->>A: Query
        A-->>L: Answer (ip + ttl)
        L-->>C: Response (answer + trace)
    end
```

---

## 📂 Project Structure

```
dns-simulation/
├── client/
│   └── client.py               # Interactive CLI client
├── servers/
│   ├── local_dns.py            # Recursive resolver + cache + analytics
│   ├── root_dns.py             # Returns TLD referrals
│   ├── tld_dns.py              # Returns zone/AUTH referrals
│   └── authoritative_dns.py   # Serves A records (truth source)
├── attacks/
│   ├── spoofed_authoritative_dns.py  # Malicious AUTH server for demos
│   └── run_security_demo.py          # One-command attack demo launcher
├── utils/
│   └── packet_format.py        # Packet schema, HMAC sign/verify, trace
├── tools/
│   ├── demo_report.py          # Analytics report from logs
│   └── benchmark_queries.py    # Cache speedup benchmark
├── cache/
│   └── cache_store.json        # TTL cache (auto-updated at runtime)
├── logs/
│   └── dns_logs.txt            # JSONL analytics log (auto-appended)
├── run_demo.py                 # 🚀 One-command launcher (all servers + client)
├── make_demo_ready.py          # Reset logs/cache + run benchmark + report
└── SECURITY_DEMOS.md           # Detailed security attack walkthrough
```

---

## 🚀 Quick Start (One Command)

From the `dns-simulation/` directory:

```bash
python run_demo.py --validate
```

This automatically:
- Starts Root DNS, TLD DNS, Authoritative DNS, and Local DNS resolver
- Launches the interactive client
- Enables HMAC signature validation (`--validate`)

Try querying these domains:

```
google.com        openai.com       github.com
wikipedia.org     mail.google.com  example.org
om.local          project.ai       rcoem.in
```

> **Note:** Domains not in the static record set are resolved via real system DNS lookup as a fallback.

---

## 🧩 Core Functionalities

### 1. Hierarchical DNS Resolution

The resolver follows the real DNS hierarchy:

1. **Local DNS** checks its in-memory + persistent cache
2. On cache miss, queries **Root DNS** → gets TLD referral
3. Queries **TLD DNS** → gets Authoritative referral
4. Queries **Authoritative DNS** → gets final IP + TTL
5. Caches result and returns traced response to client

Each hop is timestamped and included in the response trace.

---

### 2. TTL-Based Caching

- Cache is stored in `cache/cache_store.json` (JSON, human-readable)
- Each entry stores: `ip`, `ttl`, `source`, `cached_at_ms`, `expires_at_ms`
- Entries are validated on every access — expired entries are evicted automatically
- Cache is saved atomically (write-then-rename) to avoid corruption

**Cache hit flow:**
```
Client → Local DNS → [cache_hit] → Client  (fast path, ~1ms)
```

**Cache miss flow:**
```
Client → Local DNS → Root → TLD → Auth → Local DNS → Client  (full chain)
```

---

### 3. DNSSEC-like Signature Verification

Every server response is **HMAC-SHA256 signed** using a shared secret:

- `sign_packet()` computes HMAC over canonical JSON (excluding signature field)
- `verify_packet()` recomputes and compares using `hmac.compare_digest` (timing-safe)
- Local DNS rejects any unsigned or tampered responses with status `BADSIG`
- Supported per query via `--secure` flag or globally via `--validate` on the server

Shared secret can be overridden via environment variable:
```bash
DNS_SIM_SHARED_SECRET=mysecret python run_demo.py
```

---

### 4. DNS Spoofing & Cache Poisoning Demos

#### Demo A: Spoofing succeeds (validation OFF)

```bash
python attacks/run_security_demo.py --mode vulnerable
```

- A malicious `spoofed_authoritative_dns.py` replaces the real AUTH server
- Local DNS accepts the forged reply (no validation)
- Cache is poisoned with fake IP `6.6.6.6`

#### Demo B: Spoofing blocked (validation ON)

```bash
python attacks/run_security_demo.py --mode secure
```

- Same attack, but Local DNS verifies signatures
- Forged response is rejected with `BADSIG`
- Cache is **not** poisoned

**Custom target and IP:**
```bash
python attacks/run_security_demo.py --mode vulnerable --target-domain openai.com --fake-ip 1.2.3.4
```

See [`SECURITY_DEMOS.md`](SECURITY_DEMOS.md) for the full manual terminal-by-terminal walkthrough.

---

### 5. Full Resolution Trace

Every query returns a detailed trace showing each hop with:
- Server name (`LOCAL`, `ROOT`, `TLD`, `AUTH`, `SPOOFED_AUTH`)
- Event name (`cache_hit`, `cache_miss`, `root_response`, `auth_response`, etc.)
- Timestamp in milliseconds
- Metadata (referral next-hop, IPs, status codes)

Example client output:
```
Status: NOERROR (42 ms)  sig=OK
Answer: {'ip': '142.250.195.46', 'ttl': 30, 'source': 'AUTH'}
✅ Flow: CLIENT -> LOCAL -> ROOT -> TLD -> AUTH -> RESPONSE
Trace:
  01 LOCAL -> start_recursive {'root': '127.0.0.1:5301'}
  02 ROOT  -> root_response {'status': 'NOERROR', 'referral': ...}
  03 TLD   -> tld_response {'status': 'NOERROR', 'referral': ...}
  04 AUTH  -> auth_response {'status': 'NOERROR', 'answer': ...}
  05 LOCAL -> cached {'ip': '142.250.195.46', 'ttl': 30}
```

---

### 6. Advanced Client Flags

Run the client standalone with any combination of options:

```bash
python client/client.py [OPTIONS]
```

| Flag | Description |
|---|---|
| `--secure` | Enable signature validation for all queries in this session |
| `--no-cache` | Bypass Local DNS cache for every query (force full resolution) |
| `--simulate-attack` | Inject MITM tampering into the auth response (test detection) |
| `--latency <ms>` | Add artificial delay per upstream hop for visual latency demo |
| `--compare-mode` | Run vulnerable and secure resolution side-by-side for each domain |
| `--host` | Local DNS hostname (default: `127.0.0.1`) |
| `--port` | Local DNS port (default: `5300`) |

**Interactive runtime commands** (type inside the client prompt):

| Command | Description |
|---|---|
| `/mode secure` | Switch to secure (validated) mode mid-session |
| `/mode vulnerable` | Switch to vulnerable mode mid-session |
| `/compare on` | Enable compare mode for subsequent queries |
| `/compare off` | Disable compare mode |
| `exit` / `quit` | Exit the client |

---

### 7. Input Sanitization & Domain Suggestions

The client intelligently sanitizes pasted input:

- Strips `https://`, paths, query strings, `#` fragments
- Handles URL-style input like `https://mail.google.com/mail/u/0`
- Strips prompt-like prefixes (`dns>`, `>`)
- Extracts embedded domains from freeform text
- Suggests close-match domains for typos (e.g., `gogole.com` → did you mean `google.com`?)

---

### 8. Live Session Dashboard

After every query the client prints a live session summary:

```
[Dashboard] Total=5 | HitRate=60.00% | AvgLatency=21.40ms | ⚠️ Attacks Blocked=1
```

---

### 9. JSONL Analytics Logging

Every query is logged to `logs/dns_logs.txt` in JSONL format:

```json
{"t_ms": 1712000000123, "qname": "google.com", "status": "NOERROR", "cache": "HIT", "ip": "142.250.195.46", "latency_ms": 1, "mode": "secure", "attacks_blocked_increment": 0}
```

Fields logged per query:
- `t_ms` — Unix timestamp (ms)
- `qname` — queried domain name
- `status` — `NOERROR`, `NXDOMAIN`, `BADSIG`, `SERVFAIL`
- `cache` — `HIT` or `MISS`
- `ip` — resolved IP (or null)
- `latency_ms` — end-to-end resolution latency
- `mode` — `secure` or `vulnerable`
- `attacks_blocked_increment` — `1` if a spoofed response was rejected

---

### 10. Analytics Report

Generate a full analytics report from real logs:

```bash
python tools/demo_report.py
```

**Sample output:**
```
=== DNS Simulation Report ===
Total queries    : 42
Success (NOERROR): 38 (90.48%)
NXDOMAIN         : 2 (4.76%)
BADSIG           : 2 (4.76%)
Cache HIT/MISS   : 24/18 (hit ratio 57.14%)
Latency ms       : avg=18.3 p50=12.0 p95=87.5 (hit_avg=1.2, miss_avg=45.8)
Cache entries    : 8 total, 6 non-expired

Top 5 queried domains:
- google.com: 12
- github.com: 6
- openai.com: 4
- wikipedia.org: 3
- mail.google.com: 2

Cache performance gain (avg miss→hit): 97.38% faster
```

---

### 11. Benchmark Tool

Quantify cache speedup in real numbers:

```bash
python tools/benchmark_queries.py
```

Runs a set of domains twice (cold miss → warm hit) and reports latency comparison.

---

### 12. One-Command Demo Preparation

Reset and prepare a clean demo environment:

```bash
python make_demo_ready.py
```

Pipeline:
1. Clears `logs/dns_logs.txt` and `cache/cache_store.json`
2. Runs the benchmark to warm the cache
3. Generates the analytics report

---

## 🔧 Manual Server Startup (Individual Terminals)

```bash
# Terminal 1 — Root DNS
python servers/root_dns.py

# Terminal 2 — TLD DNS
python servers/tld_dns.py

# Terminal 3 — Authoritative DNS
python servers/authoritative_dns.py

# Terminal 4 — Local DNS Resolver (with DNSSEC-like validation)
python servers/local_dns.py --validate

# Terminal 5 — Client
python client/client.py
```

**Local DNS advanced flags:**

```bash
python servers/local_dns.py \
  --host 127.0.0.1 \
  --port 5300 \
  --root-host 127.0.0.1 \
  --root-port 5301 \
  --cache-path cache/cache_store.json \
  --log-path logs/dns_logs.txt \
  --timeout 0.8 \
  --retries 2 \
  --validate
```

---

## 🎥 5-Minute Presentation Demo Script

| Step | Action | What to Show |
|---|---|---|
| **1. Cache Miss** | Query `google.com` first time | Trace showing `LOCAL → ROOT → TLD → AUTH → RESPONSE`, higher latency |
| **2. Cache Hit** | Query `google.com` again | `cache_hit` event in trace, ~1ms latency |
| **3. Signature** | Point to `sig=OK` | Explain HMAC signing — "all responses are cryptographically verified" |
| **4. Spoofing** | `--simulate-attack` or `run_security_demo.py` | Show `6.6.6.6` accepted in vulnerable mode, `BADSIG` in secure mode |
| **5. Analytics** | Open `logs/dns_logs.txt` | Show JSONL events; then `python tools/demo_report.py` |

---

## 🔐 Packet Format

All messages are **JSON-over-UDP** (not RFC-1035 binary) for maximum clarity and debuggability:

```json
{
  "id": "uuid",
  "kind": "query | response",
  "qname": "google.com",
  "qtype": "A",
  "recursion_desired": true,
  "status": "NOERROR",
  "answer": { "ip": "142.250.195.46", "ttl": 30, "source": "AUTH" },
  "referral": { "next": ["127.0.0.1", 5302], "zone": "com" },
  "trace": [...],
  "meta": { "security_mode": "secure", "no_cache": false },
  "sent_at_ms": 1712000000000,
  "signature": "sha256-hmac-hex"
}
```

> Intentionally NOT RFC-1035 binary — trades wire-compatibility for human-readability, easy inspection, and live demo friendliness.

---

## 🛡️ Security Status Codes

| Status | Meaning |
|---|---|
| `NOERROR` | Successful resolution |
| `NXDOMAIN` | Domain does not exist |
| `BADSIG` | Response signature invalid — spoofing/tampering detected |
| `SERVFAIL` | Upstream server unreachable (timeout after retries) |

---

## 📋 Port Reference

| Server | Port |
|---|---|
| Local DNS Resolver | `5300` |
| Root DNS | `5301` |
| TLD DNS | `5302` |
| Authoritative DNS / Spoofed AUTH | `5303` |

**Kill all demo ports (cleanup):**
```bash
lsof -nP -iUDP:5300-5303 | awk 'NR>1{print $2}' | xargs -n1 kill
```

---

## 🧑‍💻 Tech Stack

- **Language:** Python 3.9+
- **Protocol:** UDP via `socket` (raw datagram, no frameworks)
- **Serialization:** JSON (human-readable, easily inspectable)
- **Security:** `hmac` + `hashlib.sha256` (Python stdlib, no third-party deps)
- **Cache:** JSON-on-disk with atomic write (`os.replace`)
- **Logging:** Append-only JSONL file
- **No external dependencies** — runs with stock Python

---

## 📄 License

This project is intended for educational and demonstration purposes for Computer Networks coursework.
