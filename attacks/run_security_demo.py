from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from typing import List, Set


ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def p(args: List[str]) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, *args], cwd=ROOT_DIR, stdout=None, stderr=None)


def pids_using_demo_ports() -> Set[int]:
    try:
        out = subprocess.check_output(
            ["lsof", "-nP", "-iUDP:5300-5303"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except Exception:
        return set()
    pids: Set[int] = set()
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            pids.add(int(parts[1]))
    return pids


def cleanup_ports() -> None:
    pids = pids_using_demo_ports()
    if not pids:
        return
    print(f"[security-demo] cleaning existing processes: {sorted(pids)}")
    for pid in sorted(pids):
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
    time.sleep(0.25)
    remaining = pids_using_demo_ports()
    for pid in sorted(remaining):
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass
    time.sleep(0.15)


def ensure_started(procs: List[subprocess.Popen], wait_s: float = 0.35) -> None:
    time.sleep(wait_s)
    dead = [proc for proc in procs if proc.poll() is not None]
    if dead:
        raise RuntimeError("One or more server processes exited during startup.")


def print_guide(mode: str, target_domain: str, fake_ip: str) -> None:
    print("\n" + "=" * 72)
    print(f"SECURITY DEMO MODE: {mode.upper()}")
    print("=" * 72)
    if mode == "vulnerable":
        print("Goal: show spoofing + cache poisoning success.")
        print(f"1) Query `{target_domain}` once -> expect forged IP `{fake_ip}` from SPOOFED_AUTH")
        print(f"2) Query `{target_domain}` again -> expect CACHE(SPOOFED_AUTH) (poisoned cache hit)")
    else:
        print("Goal: show spoofing blocked by validation.")
        print(f"1) Query `{target_domain}` once -> expect BADSIG")
        print("2) Query same domain again -> still blocked / no poisoned cache hit")
    print("=" * 72 + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="One-command DNS spoofing/cache-poisoning demo runner")
    parser.add_argument("--mode", choices=["vulnerable", "secure"], default="vulnerable")
    parser.add_argument("--target-domain", default="google.com")
    parser.add_argument("--fake-ip", default="6.6.6.6")
    parser.add_argument("--no-client", action="store_true", help="Run only servers, skip interactive client.")
    parser.add_argument("--no-clean", action="store_true", help="Do not auto-clean existing port users.")
    args = parser.parse_args()

    procs: List[subprocess.Popen] = []
    try:
        if not args.no_clean:
            cleanup_ports()

        # Root + TLD
        procs.append(p(["servers/root_dns.py"]))
        time.sleep(0.15)
        procs.append(p(["servers/tld_dns.py"]))
        time.sleep(0.15)

        # Spoofed authoritative replaces normal authoritative.
        procs.append(
            p(
                [
                    "attacks/spoofed_authoritative_dns.py",
                    "--target-domain",
                    args.target_domain,
                    "--fake-ip",
                    args.fake_ip,
                ]
            )
        )
        time.sleep(0.15)

        # Local DNS (validation off = vulnerable, on = secure)
        local_args = ["servers/local_dns.py"]
        if args.mode == "secure":
            local_args.append("--validate")
        procs.append(p(local_args))

        ensure_started(procs)
        print_guide(args.mode, args.target_domain, args.fake_ip)

        if not args.no_client:
            procs.append(p(["client/client.py"]))
        procs[-1].wait()
    except KeyboardInterrupt:
        pass
    finally:
        for proc in reversed(procs):
            try:
                proc.terminate()
            except Exception:
                pass
        time.sleep(0.25)
        for proc in reversed(procs):
            if proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    main()

