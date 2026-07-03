"""
F5 BIG-IP Post-Quantum Cryptography (PQC) Readiness Auditor — CLI entrypoint.

Read-only: connects via iControl REST, discovers client-ssl/server-ssl
profiles, certs, and cipher groups, scores each profile's PQC readiness,
and writes a Markdown report. Issues GET requests only.
"""
import argparse
import getpass
import os
import sys

import yaml

from .bigip_client import AuthenticationError, BigIPClient
from .pqc_auditor import audit_device
from .report_generator import generate_markdown_report
from .utils import setup_logging


def _load_config(path: str) -> dict:
    if not path or not os.path.isfile(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="f5-pqc-audit",
        description="Read-only PQC readiness audit for F5 BIG-IP TLS profiles.",
    )
    p.add_argument("--config", default="config.yaml", help="Path to config.yaml (default: ./config.yaml)")
    p.add_argument("--host", help="BIG-IP management IP or hostname")
    p.add_argument("--username", help="BIG-IP username")
    p.add_argument(
        "--password",
        help="BIG-IP password. Prefer the BIGIP_PASS environment variable or "
             "the interactive prompt over passing this on the command line.",
    )
    p.add_argument("--verify-ssl", dest="verify_ssl", action="store_true", default=None)
    p.add_argument("--no-verify-ssl", dest="verify_ssl", action="store_false")
    p.add_argument("--login-provider", default=None, help="Auth provider name (default: tmos)")
    p.add_argument("--output-dir", default=None, help="Directory for the report and log file")
    p.add_argument("--pass-threshold", type=float, default=None, help="PQC_READY tier lower bound (0-100, default 85)")
    p.add_argument("--fail-on-tier", default=None, choices=["PQC_VULNERABLE", "CLASSICAL_WEAK", "CLASSICAL_HARDENED"],
                    help="Exit non-zero if any profile is at this tier or worse")
    p.add_argument("--no-vs-lookup", action="store_true",
                    help="Skip virtual server cross-reference (faster; profile attachment won't be reported)")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = _load_config(args.config)
    bigip_cfg = cfg.get("bigip", {})
    audit_cfg = cfg.get("audit", {})

    host = args.host or bigip_cfg.get("host")
    username = args.username or bigip_cfg.get("username")
    verify_ssl = args.verify_ssl if args.verify_ssl is not None else bigip_cfg.get("verify_ssl", False)
    login_provider = args.login_provider or bigip_cfg.get("login_provider", "tmos")
    output_dir = args.output_dir or audit_cfg.get("output_dir", "./pqc_audit_output")
    green_threshold = args.pass_threshold if args.pass_threshold is not None else float(audit_cfg.get("pass_threshold", 85.0))
    fail_on_tier = args.fail_on_tier or audit_cfg.get("fail_on_tier", "PQC_VULNERABLE")

    if not host:
        print("Error: --host is required (or set bigip.host in config.yaml).", file=sys.stderr)
        return 2
    if not username:
        print("Error: --username is required (or set bigip.username in config.yaml).", file=sys.stderr)
        return 2

    password = args.password or os.environ.get("BIGIP_PASS")
    if not password:
        if not sys.stdin.isatty():
            print("Error: no password supplied. Set BIGIP_PASS or use --password on a TTY.", file=sys.stderr)
            return 2
        password = getpass.getpass(f"BIG-IP password for {username}@{host}: ")

    log = setup_logging(args.verbose, output_dir)
    log.info("Starting PQC readiness audit against %s", host)

    client = BigIPClient(
        host=host,
        username=username,
        password=password,
        verify_ssl=verify_ssl,
        verbose=args.verbose,
        login_provider=login_provider,
    )

    try:
        client.authenticate()
        results = audit_device(
            client,
            green_threshold=green_threshold,
            evaluate_virtual_servers=not args.no_vs_lookup,
        )
    except AuthenticationError as exc:
        log.error(str(exc))
        return 1
    except Exception as exc:
        log.error("Audit failed: %s", exc)
        return 1
    finally:
        client.close()

    if not results:
        log.warning("No client-ssl or server-ssl profiles were found on this device.")

    report_path = generate_markdown_report(results, output_dir, device_hostname=host)
    log.info("Report written to %s", report_path)

    tier_order = ["PQC_VULNERABLE", "CLASSICAL_WEAK", "CLASSICAL_HARDENED", "PQC_READY"]
    fail_idx = tier_order.index(fail_on_tier)
    worst = [r for r in results if tier_order.index(r.tier) <= fail_idx]
    if worst:
        log.warning("%d profile(s) at or below the '%s' tier.", len(worst), fail_on_tier)
        return 1

    log.info("Audit complete. No profiles at or below the '%s' tier.", fail_on_tier)
    return 0


if __name__ == "__main__":
    sys.exit(main())
