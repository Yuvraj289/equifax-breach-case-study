#!/usr/bin/env python3
"""Detect Apache Struts OGNL-injection attempts (CVE-2017-5638 style) in web logs.

Input : JSON-lines access log with at least: ts, src_ip, method, path, content_type, status
Output: a report of suspicious requests and per-IP counts.

Defensive tool for learning and log review. It only reads logs.
"""
import argparse
import json
import re
import sys
from collections import Counter

# Signatures: expression syntax that should never appear in a normal Content-Type header.
SIGNATURES = {
    "ognl-expression-start": re.compile(r"(%\{|\$\{|\#\{)"),
    "ognl-member-access": re.compile(r"_memberAccess", re.IGNORECASE),
    "ognl-context": re.compile(r"(xwork\.|ognl\.|OgnlContext)", re.IGNORECASE),
    "java-runtime-call": re.compile(r"(java\.lang\.(Runtime|ProcessBuilder)|getRuntime)", re.IGNORECASE),
    "shell-in-header": re.compile(r"(/bin/(ba)?sh|cmd\.exe)", re.IGNORECASE),
}

# A normal Content-Type is a media type plus optional parameters, e.g.
# "multipart/form-data; boundary=----abc"
NORMAL_CT = re.compile(r"^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+(\s*;\s*[\w-]+=[^;\s]+)*\s*$")


def classify(content_type: str):
    """Return a list of reasons why this Content-Type looks malicious (empty = clean)."""
    reasons = [name for name, rx in SIGNATURES.items() if rx.search(content_type)]
    if content_type and not reasons and not NORMAL_CT.match(content_type):
        reasons.append("malformed-content-type")
    return reasons


def scan(lines):
    hits, total, bad_lines = [], 0, 0
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            bad_lines += 1
            continue
        total += 1
        reasons = classify(rec.get("content_type", "") or "")
        if reasons:
            hits.append({**rec, "reasons": reasons})
    return total, hits, bad_lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("logfile", help="JSON-lines access log")
    ap.add_argument("--json", action="store_true", help="print hits as JSON")
    args = ap.parse_args(argv)

    with open(args.logfile, encoding="utf-8") as fh:
        total, hits, bad = scan(fh)

    if args.json:
        print(json.dumps(hits, indent=2))
    else:
        print(f"Scanned {total} requests ({bad} unparseable lines skipped)")
        print(f"Suspicious requests: {len(hits)}\n")
        for h in hits:
            print(f"[{h['ts']}] {h['src_ip']} {h['method']} {h['path']} -> {h['status']}")
            print(f"    reasons: {', '.join(h['reasons'])}")
            print(f"    content-type: {h['content_type'][:90]}")
        if hits:
            print("\nTop source IPs:")
            for ip, n in Counter(h["src_ip"] for h in hits).most_common(5):
                print(f"  {ip}: {n}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
