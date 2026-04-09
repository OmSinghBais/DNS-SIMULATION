## DNS Security Attack Demos (Spoofing + Cache Poisoning)

This file gives runnable examples you can present.

### Demo A: DNS spoofing succeeds when validation is OFF

Fastest way (one command):

```bash
python attacks/run_security_demo.py --mode vulnerable
```

Open 5 terminals in `dns-simulation/`.

1) Start root:
```bash
python servers/root_dns.py
```

2) Start tld:
```bash
python servers/tld_dns.py
```

3) Start spoofed authoritative (malicious):
```bash
python attacks/spoofed_authoritative_dns.py --target-domain google.com --fake-ip 6.6.6.6
```

4) Start local resolver WITHOUT validation:
```bash
python servers/local_dns.py
```

5) Start client:
```bash
python client/client.py
```

In client:
```text
google.com
google.com
```

Expected:
- First answer source is `SPOOFED_AUTH` with fake IP `6.6.6.6`
- Second answer should come from cache (`CACHE(SPOOFED_AUTH)`)

This demonstrates:
- **DNS spoofing** (forged answer accepted)
- **Cache poisoning** (forged answer persisted in local cache)

---

### Demo B: DNS spoofing blocked when validation is ON

Fastest way (one command):

```bash
python attacks/run_security_demo.py --mode secure
```

Repeat same setup, but start local resolver with validation:

```bash
python servers/local_dns.py --validate
```

Now in client:
```text
google.com
```

Expected:
- Status should be `BADSIG`
- Local resolver rejects unsigned forged reply
- Cache is not poisoned

This demonstrates spoofing/poisoning mitigation by signature verification.

---

### Cleanup between demos

```bash
lsof -nP -iUDP:5300-5303 | awk 'NR>1{print $2}' | xargs -n1 kill
```

