#!/usr/bin/env python3
"""CI/CD policy gate: polls a DeFiSentinel scan and exits with a code CI can act on.

Exit codes: 0 = PASS, 1 = WARN (non-blocking by default), 2 = BLOCK, 3 = error/timeout.
Usage: policy_gate.py --api-url https://sentinel.example.com --token $TOKEN --scan-id <uuid>
       [--fail-on-warn] [--timeout 1800] [--poll 10]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

TERMINAL = {"COMPLETED", "FAILED", "DEAD_LETTER"}


def _get(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api-url", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--scan-id", required=True)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--poll", type=int, default=10)
    ap.add_argument("--fail-on-warn", action="store_true")
    args = ap.parse_args()

    base = args.api_url.rstrip("/")
    deadline = time.time() + args.timeout
    while True:
        try:
            scan = _get(f"{base}/api/v1/scans/{args.scan_id}", args.token)
        except urllib.error.URLError as e:
            print(f"policy_gate: error contacting API: {e}", file=sys.stderr)
            return 3
        status = scan["status"]
        if status in TERMINAL:
            break
        if time.time() > deadline:
            print(f"policy_gate: timed out waiting for scan (last status: {status})", file=sys.stderr)
            return 3
        time.sleep(args.poll)

    if status != "COMPLETED":
        print(f"policy_gate: scan did not complete (status={status}, error={scan.get('error', '')})",
              file=sys.stderr)
        return 3

    policy = _get(f"{base}/api/v1/scans/{args.scan_id}/policy", args.token)
    decision, reasons = policy["decision"], policy.get("reasons", [])
    print(f"DeFiSentinel policy decision: {decision}")
    for r in reasons:
        print(f"  - {r}")
    print(f"SARIF report: {base}/api/v1/scans/{args.scan_id}/sarif")

    if decision == "BLOCK":
        return 2
    if decision == "WARN":
        return 1 if args.fail_on_warn else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
