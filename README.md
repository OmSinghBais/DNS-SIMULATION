## 🌐 Local DNS System Simulation (Resume-Grade CN Project)

This project is a **fully working DNS resolution simulator** that runs locally and demonstrates how DNS behaves as a distributed system:

- **UDP client/server architecture**
- **Hierarchical resolution path**: Local Resolver → Root → TLD → Authoritative
- **TTL-based caching** (cache hit vs miss performance)
- **Traceable resolution steps** (every hop is visible)
- **Reliability**: timeouts + retries (controlled, demo-friendly)
- **Security demo (DNSSEC-like)**: responses are **HMAC-signed**; Local DNS can reject forged replies with `--validate`
- **Web-backed fallback**: authoritative layer resolves non-demo domains using system DNS

> It’s intentionally **JSON-over-UDP** (not RFC-1035 binary DNS) to make the system easy to inspect, debug, and present live.

## 🏗️ Architecture

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Local DNS (recursive + cache)
    participant R as Root DNS
    participant T as TLD DNS
    participant A as Authoritative DNS

    C->>L: UDP Query (qname)
    alt Cache hit
        L-->>C: UDP Response (answer + trace)
    else Cache miss
        L->>R: Query
        R-->>L: Referral to TLD
        L->>T: Query
        T-->>L: Referral to AUTH
        L->>A: Query
        A-->>L: Answer (ip + ttl)
        L-->>C: Response (answer + trace)
    end
```

## 📂 Structure

- `client/client.py`: interactive CLI client
- `servers/local_dns.py`: recursive resolver + cache + analytics log
- `servers/root_dns.py`: returns TLD referrals
- `servers/tld_dns.py`: returns zone referrals
- `servers/authoritative_dns.py`: serves A records (truth source)
- `utils/packet_format.py`: packet schema, trace, HMAC signing/verification
- `cache/cache_store.json`: TTL cache (auto-updated)
- `logs/dns_logs.txt`: JSONL analytics (auto-appended)

## 🚀 Run (one command)

From `dns-simulation/`:

```bash
python run_demo.py --validate
```

This launches all servers + the interactive client. Type domains like:

- `google.com`
- `openai.com`
- `example.org`
- `om.local`
- `project.ai`
- `github.com`
- `mail.google.com`
- `wikipedia.org`

Demo note:
- The simulator has built-in static records for repeatable demos.
- If a domain is not in static records, it tries real web DNS lookup and returns that IP.

Advanced client flags:

```bash
python client/client.py --secure --latency 200
python client/client.py --no-cache
python client/client.py --simulate-attack
python client/client.py --compare-mode
```

- `--secure`: per-query secure validation mode
- `--no-cache`: bypass local cache
- `--simulate-attack`: inject tampering to demonstrate spoofing path
- `--latency <ms>`: add artificial latency at ROOT/TLD/AUTH (visual impact)
- `--compare-mode`: run vulnerable vs secure side-by-side for same query

## 🎥 5-minute “teacher-proof” demo script

- **Step 1 (cache miss)**: query `google.com`
  - Show the **trace** (Local → Root → TLD → Auth)
  - Show latency is higher
- **Step 2 (cache hit)**: query `google.com` again
  - Show **cache hit** and faster latency
- **Step 3 (security)**: point out `sig=OK` and explain:
  - “All server responses are signed; local DNS verifies signatures when `--validate` is enabled.”
- **Step 4 (analytics)**: open `logs/dns_logs.txt` and show JSON lines for HIT/MISS + latency.

## 🔧 Run servers manually (optional)

```bash
python servers/root_dns.py
python servers/tld_dns.py
python servers/authoritative_dns.py
python servers/local_dns.py --validate
python client/client.py
```

## 📊 Professor-Wow Analytics

After running demos, generate a project report from real logs:

```bash
python tools/demo_report.py
```

This prints:
- success rate and NXDOMAIN rate
- cache hit ratio
- latency metrics (avg/p50/p95)
- top queried domains
- cache performance gain (miss vs hit)

Run a quick live benchmark (shows cache acceleration quantitatively):

```bash
python tools/benchmark_queries.py
```

## 🧪 One-command demo preparation

```bash
python make_demo_ready.py
```

Pipeline:
- clears logs and cache
- runs benchmark
- generates report
