#!/usr/bin/env python3
"""Check TLS certificate expiry for a list of hosts (standard library only).

Equifax's traffic-inspection device ran with an expired certificate for about 19 months,
so it could not inspect encrypted traffic. This tool is a simple way to avoid that failure
mode: run it from cron and alert on WARN/CRITICAL/EXPIRED.

Exit codes: 0 all OK, 1 warnings, 2 critical or expired, 3 connection errors only.
"""
import argparse
import socket
import ssl
import sys
import time

DAY = 86400


def check(host: str, port: int = 443, timeout: float = 5.0):
    """Return (status, days_left, detail) for one host."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        if "expired" in str(exc).lower():
            return "EXPIRED", None, "certificate has expired"
        return "ERROR", None, f"certificate verification failed: {exc.verify_message}"
    except (OSError, ssl.SSLError) as exc:
        return "ERROR", None, f"connection failed: {exc}"

    days_left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // DAY)
    return "OK", days_left, cert["notAfter"]


def level(days_left: int, warn: int, crit: int) -> str:
    if days_left < 0:
        return "EXPIRED"
    if days_left <= crit:
        return "CRITICAL"
    if days_left <= warn:
        return "WARN"
    return "OK"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("hosts", nargs="+", help="host or host:port")
    ap.add_argument("--warn", type=int, default=30, help="warn below N days (default 30)")
    ap.add_argument("--crit", type=int, default=7, help="critical below N days (default 7)")
    args = ap.parse_args(argv)

    worst, errors = 0, 0
    for target in args.hosts:
        host, _, port = target.partition(":")
        status, days, detail = check(host, int(port or 443))
        if status == "OK":
            status = level(days, args.warn, args.crit)
            detail = f"{days} days left (expires {detail})"
        print(f"{status:<9} {target:<30} {detail}")
        if status == "ERROR":
            errors += 1
        else:
            worst = max(worst, {"OK": 0, "WARN": 1, "CRITICAL": 2, "EXPIRED": 2}[status])
    if worst:
        return worst
    return 3 if errors == len(args.hosts) else 0


if __name__ == "__main__":
    sys.exit(main())
