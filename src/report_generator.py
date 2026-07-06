"""
Markdown report generation for PQC audit results.

Secondary format — HTML (html_report.py) is the primary executive-facing
report. This is kept for terminal-friendly/diffable output (CI logs, PR
comments, grep-ability).
"""
from pathlib import Path
from typing import List, Optional

from .pqc_auditor import PQCResult
from .ssl_endpoint_inventory import SSLEndpointRow
from .utils import ensure_dir, iso_timestamp, sanitize_filename


def _profile_section(result: PQCResult) -> str:
    lines = []
    lines.append(f"## {_emoji_for(result)} `{result.full_path}` ({result.profile_type}-ssl)")
    lines.append("")
    lines.append(f"**Posture Score:** {result.score:.1f} / 100 — **{result.tier_label}**")
    if result.has_hard_triggers:
        lines.append("")
        lines.append("**Hard triggers:**")
        for cb in result.circuit_breakers_triggered:
            lines.append(f"- 🔴 {cb}")
    lines.append("")

    lines.append("**Protocol / cipher summary**")
    lines.append("")
    if result.protocol_detection == "unknown":
        lines.append("- Enabled TLS/SSL versions: *could not be determined from the API response for this TMOS version*")
        lines.append("- Legacy protocol check: *could not be determined from the API response for this TMOS version*")
    else:
        lines.append(f"- Enabled TLS/SSL versions: {', '.join(result.protocols_enabled) or 'none'}")
        if result.legacy_protocols_enabled:
            lines.append(f"- Legacy protocols enabled: {', '.join(result.legacy_protocols_enabled)}")
        else:
            lines.append("- No legacy protocol versions (SSLv3/TLS1.0/TLS1.1) enabled")

    lines.append(f"- Cipher String: `{result.cipher_string}`")
    lines.append(f"- Cipher Group: `{result.cipher_group}`")
    lines.append(f"- Cipher source (active): `{result.cipher_source}`")
    if result.cipher_evaluation == "unknown":
        lines.append("- Cipher forward-secrecy: *not automatically resolvable (macro/DEFAULT cipher string or unresolved cipher group — verify manually)*")
    elif result.cipher_evaluation == "pfs_only":
        lines.append("- Cipher forward-secrecy: all evaluated suites are forward-secret")
    else:
        lines.append(
            f"- Cipher forward-secrecy: **{len(result.non_pfs_ciphers)} non-forward-secret suite(s)/rule(s)** present"
        )
    if result.cipher_default_bundle_resolved:
        lines.append(
            f"  - Cipher String \"DEFAULT\" was expanded to the known TMOS {result.tmos_major_version}.x "
            f"DEFAULT cipher bundle (F5 KB K000134647) for this evaluation — verify against "
            f"`tmm --clientciphers DEFAULT` on this device if it's running a hotfix level where "
            f"that list may have changed."
        )
    if not result.pqc_hybrid_detected:
        pqc_line = "No PQC-hybrid group in dh-groups"
    elif not result.pqc_hybrid_active:
        pqc_line = f"Configured but inactive — TLS 1.3 disabled (dh-groups: {', '.join(result.pqc_dh_groups)})"
    elif result.pqc_hybrid_deprecated_only:
        pqc_line = f"Active — deprecated group only, migrate to ML-KEM (dh-groups: {', '.join(result.pqc_dh_groups)})"
    else:
        pqc_line = f"Active (ML-KEM / FIPS 203) — dh-groups: {', '.join(result.pqc_dh_groups)}"
    if result.pqc_dh_group_order_issue:
        pqc_line += " — DH-group order bug present (K000161411 / Bug 2064505)"
    lines.append(f"- PQC-hybrid key exchange: {pqc_line}")
    lines.append("")

    if result.cert_findings:
        lines.append("**Certificate chain**")
        lines.append("")
        lines.append(
            "| Ref | Cert Path | Subject | SAN | Key Type | Key Bits | Signature Algorithm | "
            "Classification | Expires | Days Remaining |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for c in result.cert_findings:
            days_display = (
                f"EXPIRED {abs(c.days_until_expiration)}d ago"
                if c.days_until_expiration is not None and c.days_until_expiration < 0
                else (str(c.days_until_expiration) if c.days_until_expiration is not None else "unknown")
            )
            lines.append(
                f"| {c.ref_name} | `{c.cert_path or '—'}` | {c.subject} | {c.san} | {c.key_type} | "
                f"{c.key_bits if c.key_bits else '?'} | {c.signature_algorithm} | {c.classification} | "
                f"{c.expiration_date} | {days_display} |"
            )
        lines.append("")

    if result.attached_virtual_servers is not None:
        if result.attached_virtual_servers:
            lines.append(f"**Attached virtual servers:** {', '.join(result.attached_virtual_servers)}")
        else:
            lines.append("**Attached virtual servers:** none found — profile may be unused")
        lines.append("")

    if result.contributing_factors:
        lines.append("**Findings**")
        lines.append("")
        lines.append("| Finding | Deduction | Remediation |")
        lines.append("|---|---|---|")
        for f in result.contributing_factors:
            lines.append(f"| {f['label']}: {f['description']} | -{f['deduction']:.0f} | {f['remediation']} |")
        lines.append("")
    else:
        lines.append("_No findings — profile is fully classically hardened with a PQC-hybrid group configured._")
        lines.append("")

    lines.append("---")
    lines.append("")
    return "\n".join(lines)


def _emoji_for(result: PQCResult) -> str:
    return _tier_emoji_for_name(result.tier)


def _tier_emoji_for_name(tier_name: str) -> str:
    from .pqc_scoring_config import PQC_SCORING_CONFIG
    for band in PQC_SCORING_CONFIG["bands"]:
        if band["name"] == tier_name:
            return band["emoji"]
    return "⚪"


def generate_summary_table(results: List[PQCResult]) -> str:
    lines = ["| Profile | Type | Score | Tier | Hard Triggers |", "|---|---|---|---|---|"]
    for r in sorted(results, key=lambda x: x.score):
        triggers = "; ".join(r.circuit_breakers_triggered) if r.circuit_breakers_triggered else "—"
        lines.append(f"| `{r.full_path}` | {r.profile_type}-ssl | {r.score:.1f} | {_emoji_for(r)} {r.tier_label} | {triggers} |")
    return "\n".join(lines)


def _endpoint_inventory_table(rows: List[SSLEndpointRow]) -> str:
    if not rows:
        return "_No virtual servers with a client-ssl or server-ssl profile attached were found._"
    lines = [
        "| Status | Virtual Server | Partition | Virtual IP | Port | Client SSL Profile | "
        "Client TLS Versions | Client Cipher String | Client Cipher Group | Client PQC Status | "
        "Server SSL Profile(s) | Server TLS Versions | Server Cipher String(s) | Server Cipher Group(s) | Server PQC Status | "
        "Cert Ref | Certificate Subject | Certificate SAN | Cert Expiration | Days Remaining |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        status = f"{_tier_emoji_for_name(r.compliance_tier)} {r.compliance_label}"
        lines.append(
            f"| {status} | {r.vs_name} | {r.vs_partition} | {r.virtual_ip} | {r.service_port} | "
            f"{r.client_ssl_profile} | {r.client_tls_versions} | `{r.client_cipher_string}` | `{r.client_cipher_group}` | {r.client_pqc_status} | "
            f"{r.server_ssl_profiles} | {r.server_tls_versions} | `{r.server_cipher_strings}` | `{r.server_cipher_groups}` | {r.server_pqc_status} | "
            f"{r.cert_ref} | {r.cert_subject} | {r.cert_san} | {r.cert_expiration} | {r.cert_days_remaining} |"
        )
    return "\n".join(lines)


def generate_markdown_report(
    results: List[PQCResult],
    output_dir: str,
    device_hostname: str = "",
    endpoint_rows: Optional[List[SSLEndpointRow]] = None,
    partitions_scanned: Optional[List[str]] = None,
    partitions_without_ssl_objects: Optional[List[str]] = None,
) -> Path:
    """Write a single Markdown report covering every scored SSL profile."""
    reports_dir = ensure_dir(Path(output_dir) / "reports")
    ts = iso_timestamp()
    n_total = len(results)
    n_red = sum(1 for r in results if r.tier == "PQC_VULNERABLE")
    n_amber = sum(1 for r in results if r.tier == "CLASSICAL_WEAK")
    n_yellow = sum(1 for r in results if r.tier == "CLASSICAL_HARDENED")
    n_green = sum(1 for r in results if r.tier == "PQC_READY")

    parts = [
        f"# PQC Readiness Audit Report",
        "",
        f"**Device:** {device_hostname or 'unknown'}  ",
        f"**Generated:** {ts}  ",
        f"**Partitions scanned:** {', '.join(partitions_scanned) if partitions_scanned else 'unknown'}  ",
        f"**Profiles evaluated:** {n_total}",
        "",
    ]

    if partitions_without_ssl_objects:
        parts += [
            f"> **Note:** {len(partitions_without_ssl_objects)} partition(s) had no "
            f"client-ssl/server-ssl/certificate/virtual-server objects in this run: "
            f"{', '.join(partitions_without_ssl_objects)}. If SSL configuration is "
            f"expected there, verify the authenticated account's Partition Access "
            f"includes it.",
            "",
    ]

    if endpoint_rows is not None:
        parts += [
            "## TLS/SSL Endpoint Inventory",
            "",
            _endpoint_inventory_table(endpoint_rows),
            "",
        ]

    parts += [
        "## Summary",
        "",
        f"- 🔴 Vulnerable — Review Now: {n_red}",
        f"- 🟠 Classical Hygiene Gaps: {n_amber}",
        f"- 🟡 Classically Hardened (no PQC yet): {n_yellow}",
        f"- 🟢 PQC-Hybrid Ready: {n_green}",
        "",
        generate_summary_table(results),
        "",
        "## Profile Detail",
        "",
    ]
    for r in sorted(results, key=lambda x: x.score):
        parts.append(_profile_section(r))

    content = "\n".join(parts)
    filename = f"PQC_audit_{sanitize_filename(device_hostname or 'device')}_{ts.replace(':', '')}.md"
    out_path = reports_dir / filename
    out_path.write_text(content, encoding="utf-8")
    return out_path
