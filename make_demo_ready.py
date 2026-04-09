from __future__ import annotations

import json
import os
import subprocess
import sys


ROOT = os.path.dirname(os.path.abspath(__file__))


def run(cmd: list[str]) -> int:
    return subprocess.call(cmd, cwd=ROOT)


def main() -> None:
    logs = os.path.join(ROOT, "logs", "dns_logs.txt")
    cache = os.path.join(ROOT, "cache", "cache_store.json")
    os.makedirs(os.path.dirname(logs), exist_ok=True)
    os.makedirs(os.path.dirname(cache), exist_ok=True)

    with open(logs, "w", encoding="utf-8") as f:
        f.write("")
    with open(cache, "w", encoding="utf-8") as f:
        json.dump({}, f)

    print("✅ Cleared logs and cache")
    print("ℹ️ Start demo server in another terminal: python run_demo.py --validate")
    print("ℹ️ Then benchmark + report will run against localhost:5300\n")

    bench_code = run([sys.executable, "tools/benchmark_queries.py"])
    report_code = run([sys.executable, "tools/demo_report.py"])

    if bench_code == 0 and report_code == 0:
        print("\n✅ Demo-ready pipeline complete")
    else:
        print("\n⚠️ Pipeline finished with issues (ensure server is running)")


if __name__ == "__main__":
    main()

