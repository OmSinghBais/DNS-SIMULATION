from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from typing import List, Set


def p(args: List[str], cwd: str) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, *args],
        cwd=cwd,
        stdout=None,
        stderr=None,
    )


def pids_using_dns_ports() -> Set[int]:
    """
    Return PIDs listening on demo UDP ports 5300-5303.
    """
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


def cleanup_existing_dns_processes(verbose: bool = True) -> None:
    pids = pids_using_dns_ports()
    if not pids:
        return
    if verbose:
        print(f"[run_demo] cleaning stale DNS processes on ports 5300-5303: {sorted(pids)}")
    for pid in sorted(pids):
        try:
            os.kill(pid, 15)  # SIGTERM
        except Exception:
            pass
    time.sleep(0.25)

    remaining = pids_using_dns_ports()
    for pid in sorted(remaining):
        try:
            os.kill(pid, 9)  # SIGKILL
        except Exception:
            pass
    if remaining:
        time.sleep(0.15)


def ensure_started(procs: List[subprocess.Popen], wait_s: float = 0.25) -> None:
    """
    Fail fast if any server process exits immediately (e.g. bind error).
    """
    time.sleep(wait_s)
    dead = [proc for proc in procs if proc.poll() is not None]
    if dead:
        raise RuntimeError("One or more DNS servers failed to start (likely port conflict).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the full DNS simulation demo")
    parser.add_argument("--validate", action="store_true", help="Enable response validation (recommended for demo).")
    parser.add_argument("--no-client", action="store_true", help="Only run servers; don't launch client.")
    parser.add_argument(
        "--no-clean",
        action="store_true",
        help="Do not auto-kill processes already bound to demo ports (5300-5303).",
    )
    args = parser.parse_args()

    root = os.path.dirname(os.path.abspath(__file__))

    procs: List[subprocess.Popen] = []
    try:
        if not args.no_clean:
            cleanup_existing_dns_processes()

        procs.append(p(["servers/root_dns.py"], cwd=root))
        time.sleep(0.15)
        procs.append(p(["servers/tld_dns.py"], cwd=root))
        time.sleep(0.15)
        procs.append(p(["servers/authoritative_dns.py"], cwd=root))
        time.sleep(0.15)

        local_args = ["servers/local_dns.py"]
        if args.validate:
            local_args.append("--validate")
        procs.append(p(local_args, cwd=root))

        ensure_started(procs, wait_s=0.35)
        if not args.no_client:
            procs.append(p(["client/client.py"], cwd=root))

        # Wait for the last process (client if launched, otherwise local dns)
        procs[-1].wait()
    except RuntimeError as e:
        print(f"[run_demo] startup error: {e}")
    except KeyboardInterrupt:
        pass
    finally:
        for proc in reversed(procs):
            try:
                proc.terminate()
            except Exception:
                pass
        # Give processes a moment, then kill if needed.
        time.sleep(0.3)
        for proc in reversed(procs):
            if proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    main()

