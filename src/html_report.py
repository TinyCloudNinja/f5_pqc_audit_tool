"""
Primary report format: a self-contained, single-file HTML executive
dashboard for PQC readiness.

Visual language (dark navy header, sidebar nav + swap-in detail panels,
badge/pill/table styling, tier color coding) is carried over from the
sibling f5_aWAF_Policy_Audit tool's HTML dashboard so both audit tools
produce reports that read as one family for reviewers who see both.

The report leads with the TLS/SSL Endpoint Inventory table (virtual
server -> client-ssl/server-ssl profile -> certificate), since identifying
what's actually terminating/re-encrypting TLS and with which cert is the
primary thing an executive reviewer needs — PQC posture detail follows
below it.
"""
from __future__ import annotations

import html as _html_mod
import json
from pathlib import Path
from typing import List, Optional

from .pqc_auditor import PQCResult
from .pqc_scoring_config import PQC_SCORING_CONFIG
from .ssl_endpoint_inventory import SSLEndpointRow
from .utils import ensure_dir, get_logger, iso_timestamp, sanitize_filename

_log = get_logger("html_report")


def _esc(value) -> str:
    return _html_mod.escape(str(value if value is not None else ""), quote=True)


def _tier_emoji(tier_name: str) -> str:
    for band in PQC_SCORING_CONFIG["bands"]:
        if band["name"] == tier_name:
            return band["emoji"]
    return "⚪"


def _tier_css_class(tier_name: str) -> str:
    return {
        "PQC_VULNERABLE": "tier-red",
        "CLASSICAL_WEAK": "tier-amber",
        "CLASSICAL_HARDENED": "tier-yellow",
        "PQC_READY": "tier-green",
    }.get(tier_name, "")


# ── TLS/SSL Endpoint Inventory table (primary section) ───────────────────────────

_ENDPOINT_HEADERS = [
    "Status",
    "Virtual Server", "Partition", "Virtual IP", "Port",
    "Client SSL Profile", "Client TLS Versions", "Client Cipher String", "Client Cipher Group", "Client PQC Status",
    "Server SSL Profile(s)", "Server TLS Versions", "Server Cipher String(s)", "Server Cipher Group(s)", "Server PQC Status",
    "Cert Ref", "Certificate Subject", "Certificate SAN", "Cert Expiration", "Days Remaining",
]


def _status_ball_cell(tier: str, label: str) -> str:
    css_class = _tier_css_class(tier)
    title = _esc(label)
    if not css_class:
        return f"<td><span class='status-ball status-ball-unknown' title='{title}' aria-label='{title}'></span> <span class='status-ball-label'>{_esc(label)}</span></td>"
    return (
        f"<td><span class='status-ball {css_class}' title='{title}' aria-label='{title}'></span> "
        f"<span class='status-ball-label'>{_esc(label)}</span></td>"
    )


def _build_endpoint_table(rows: List[SSLEndpointRow]) -> str:
    if not rows:
        return (
            "<p class='muted'>No virtual servers with a client-ssl or "
            "server-ssl profile attached were found on this device.</p>"
        )

    header_cells = "".join(f"<th>{_esc(h)}</th>" for h in _ENDPOINT_HEADERS)
    header_cells += "<th class='no-export expand-col'>Copy</th>"

    body_rows = []
    for r in rows:
        cells = [
            r.vs_name, r.vs_partition, r.virtual_ip, r.service_port,
            r.client_ssl_profile, r.client_tls_versions, r.client_cipher_string, r.client_cipher_group, r.client_pqc_status,
            r.server_ssl_profiles, r.server_tls_versions, r.server_cipher_strings, r.server_cipher_groups, r.server_pqc_status,
            r.cert_ref, r.cert_subject, r.cert_san, r.cert_expiration, r.cert_days_remaining,
        ]
        tds = _status_ball_cell(r.compliance_tier, r.compliance_label)
        tds += "".join(f"<td>{_esc(c)}</td>" for c in cells)
        tds += "<td class='no-export'><button type='button' class='btn-row-copy' title='Copy this row (tab-separated, paste into Excel)'>Copy row</button></td>"
        row_cls = _tier_css_class(r.compliance_tier)
        row_cls_attr = f" class='{row_cls}'" if row_cls else ""
        body_rows.append(f"<tr{row_cls_attr}>{tds}</tr>")

    return (
        "<div class='table-scroll'>"
        "<table class='results endpoint-table' id='endpoint-table'>"
        f"<thead><tr>{header_cells}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table>"
        "</div>"
    )


def _build_endpoints_section(rows: List[SSLEndpointRow]) -> str:
    return (
        "<section id='endpoints-view' class='view active' role='region' aria-label='TLS/SSL Endpoint Inventory'>"
        "<h2>TLS/SSL Endpoint Inventory</h2>"
        "<p class='muted'>Every virtual server with a client-ssl and/or server-ssl profile attached. "
        "A virtual server with multiple client-ssl profiles (SNI) or multiple certificates in a "
        "profile's certificate/key chain gets one row per certificate served. The <strong>Status</strong> "
        "ball reflects that row's client-ssl profile posture tier (server-ssl profile when a row has no "
        "client-ssl side) from the PQC Posture Summary: "
        "<span class='status-ball tier-red'></span> Vulnerable — Review Now, "
        "<span class='status-ball tier-amber'></span> Classical Hygiene Gaps, "
        "<span class='status-ball tier-yellow'></span> Classically Hardened (no PQC yet), "
        "<span class='status-ball tier-green'></span> PQC-Hybrid Ready.</p>"
        "<div class='toolbar'>"
        "<input type='search' id='endpoint-filter' class='filter-input' placeholder='Filter by VS name, IP, cert subject/SAN…' aria-label='Filter endpoint table'>"
        "<button type='button' class='btn btn-copy-table' data-table='endpoint-table' title='Copy the whole table (tab-separated, paste into Excel)'>Copy table</button>"
        f"<span class='muted'>{len(rows)} endpoint row(s)</span>"
        "</div>"
        f"{_build_endpoint_table(rows)}"
        "</section>"
    )


# ── Summary view ─────────────────────────────────────────────────────────────────

def _build_summary_section(results: List[PQCResult]) -> str:
    ordered = sorted(results, key=lambda r: r.score)
    counts = {"PQC_VULNERABLE": 0, "CLASSICAL_WEAK": 0, "CLASSICAL_HARDENED": 0, "PQC_READY": 0}
    for r in ordered:
        counts[r.tier] = counts.get(r.tier, 0) + 1

    bar = "<div class='summary-bar'>"
    for band in PQC_SCORING_CONFIG["bands"]:
        bar += f"<span class='{_tier_css_class(band['name'])}'>{band['emoji']} {_esc(band['label'])}: {counts.get(band['name'], 0)}</span>"
    bar += "</div>"

    header_cells = "".join(f"<th>{h}</th>" for h in ["Profile", "Type", "Score", "Tier", "Hard Triggers"])
    header_cells += "<th class='no-export expand-col'>Copy</th>"
    body_rows = []
    for r in ordered:
        triggers = "; ".join(r.circuit_breakers_triggered) if r.circuit_breakers_triggered else "—"
        cells = [r.full_path, f"{r.profile_type}-ssl", f"{r.score:.1f}", f"{_tier_emoji(r.tier)} {r.tier_label}", triggers]
        tds = "".join(f"<td>{_esc(c)}</td>" for c in cells)
        tds += "<td class='no-export'><button type='button' class='btn-row-copy'>Copy row</button></td>"
        body_rows.append(f"<tr class='{_tier_css_class(r.tier)}'>{tds}</tr>")

    table = (
        "<div class='table-scroll'>"
        "<table class='results' id='profile-summary-table'>"
        f"<thead><tr>{header_cells}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table>"
        "</div>"
    )

    return (
        "<section id='summary-view' class='view' role='region' aria-label='PQC posture summary'>"
        "<h2>PQC Posture Summary</h2>"
        f"{bar}"
        "<div class='toolbar'>"
        "<button type='button' class='btn btn-copy-table' data-table='profile-summary-table'>Copy table</button>"
        "</div>"
        f"{table}"
        "</section>"
    )


# ── Per-profile detail ──────────────────────────────────────────────────────────

def _cert_findings_table(result: PQCResult) -> str:
    if not result.cert_findings:
        return "<p class='muted'>No certificate/key chain configured on this profile.</p>"
    rows = []
    for c in result.cert_findings:
        days_display = (
            f"EXPIRED {abs(c.days_until_expiration)}d ago" if c.days_until_expiration is not None and c.days_until_expiration < 0
            else (str(c.days_until_expiration) if c.days_until_expiration is not None else "unknown")
        )
        rows.append(
            "<tr>"
            f"<td>{_esc(c.ref_name)}</td><td><code>{_esc(c.cert_path or '—')}</code></td>"
            f"<td>{_esc(c.subject)}</td><td>{_esc(c.san)}</td>"
            f"<td>{_esc(c.key_type)}</td><td>{_esc(c.key_bits if c.key_bits else '?')}</td>"
            f"<td>{_esc(c.signature_algorithm)}</td><td>{_esc(c.classification)}</td>"
            f"<td>{_esc(c.expiration_date)}</td><td>{_esc(days_display)}</td>"
            "</tr>"
        )
    return (
        "<table class='findings'>"
        "<thead><tr><th>Ref</th><th>Cert Path</th><th>Subject</th><th>SAN</th>"
        "<th>Key Type</th><th>Key Bits</th><th>Signature Algorithm</th><th>Classification</th>"
        "<th>Expires</th><th>Days Remaining</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table>"
    )


def _findings_table(result: PQCResult) -> str:
    if not result.contributing_factors:
        return "<p class='muted'>No findings — fully classically hardened with a PQC-hybrid group configured.</p>"
    rows = []
    for f in result.contributing_factors:
        rows.append(
            "<tr>"
            f"<td>{_esc(f['label'])}<div class='muted'>{_esc(f['description'])}</div></td>"
            f"<td>-{f['deduction']:.0f}</td>"
            f"<td>{_esc(f['remediation'])}</td>"
            "</tr>"
        )
    return (
        "<table class='findings'>"
        "<thead><tr><th>Finding</th><th>Deduction</th><th>Remediation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table>"
    )


def _profile_detail_html(result: PQCResult, section_id: str) -> str:
    tier_cls = _tier_css_class(result.tier)
    triggers_html = ""
    if result.has_hard_triggers:
        items = "".join(f"<li>{_esc(t)}</li>" for t in result.circuit_breakers_triggered)
        triggers_html = f"<p><strong>Hard triggers:</strong></p><ul>{items}</ul>"

    if result.protocol_detection == "unknown":
        versions_line = "Enabled TLS/SSL versions: <em>could not be determined from the API response for this TMOS version</em>"
    else:
        versions_line = f"Enabled TLS/SSL versions: <strong>{_esc(', '.join(result.protocols_enabled) or 'none')}</strong>"

    if result.protocol_detection == "unknown":
        protocol_line = "Legacy protocol check: <em>could not be determined from the API response for this TMOS version</em>"
    elif result.legacy_protocols_enabled:
        protocol_line = f"Legacy protocols enabled: <strong>{_esc(', '.join(result.legacy_protocols_enabled))}</strong>"
    else:
        protocol_line = "No legacy protocol versions (SSLv3/TLS1.0/TLS1.1) enabled"

    cipher_config_line = (
        f"<div>Cipher String: <code>{_esc(result.cipher_string)}</code></div>"
        f"<div>Cipher Group: <code>{_esc(result.cipher_group)}</code></div>"
    )

    if result.cipher_evaluation == "unknown":
        cipher_line = "Cipher forward-secrecy: <em>not automatically resolvable (macro/DEFAULT cipher string or unresolved cipher group — verify manually)</em>"
    elif result.cipher_evaluation == "pfs_only":
        cipher_line = "Cipher forward-secrecy: all evaluated suites are forward-secret"
    else:
        cipher_line = f"Cipher forward-secrecy: <strong>{len(result.non_pfs_ciphers)} non-forward-secret suite(s)/rule(s)</strong> present"

    if result.cipher_default_bundle_resolved:
        cipher_line += (
            f"<div class='muted'>Cipher String \"DEFAULT\" was expanded to the known TMOS "
            f"{result.tmos_major_version}.x DEFAULT cipher bundle (F5 KB K000134647) for this "
            f"evaluation — verify against <code>tmm --clientciphers DEFAULT</code> on this "
            f"device if it's running a hotfix level where that list may have changed.</div>"
        )

    if not result.pqc_hybrid_detected:
        pqc_status = "No PQC-hybrid group in dh-groups"
    elif not result.pqc_hybrid_active:
        pqc_status = f"Configured but inactive — TLS 1.3 disabled (dh-groups: {', '.join(result.pqc_dh_groups)})"
    elif result.pqc_hybrid_deprecated_only:
        pqc_status = f"Active — deprecated group only, migrate to ML-KEM (dh-groups: {', '.join(result.pqc_dh_groups)})"
    else:
        pqc_status = f"Active (ML-KEM / FIPS 203) — dh-groups: {', '.join(result.pqc_dh_groups)}"
    if result.pqc_dh_group_order_issue:
        pqc_status += " — DH-group order bug present (K000161411 / Bug 2064505)"

    vs_line = ""
    if result.attached_virtual_servers is not None:
        vs_line = (
            f"<div>Attached virtual servers: {_esc(', '.join(result.attached_virtual_servers))}</div>"
            if result.attached_virtual_servers
            else "<div class='muted'>Attached virtual servers: none found — profile may be unused</div>"
        )

    return (
        f"<div class='legacy-policy-panel' id='{section_id}'>"
        f"<h2>{_tier_emoji(result.tier)} <code>{_esc(result.full_path)}</code> ({_esc(result.profile_type)}-ssl)</h2>"
        "<div class='meta-card'><table><tbody>"
        f"<tr><td>Posture Score</td><td>{result.score:.1f} / 100</td></tr>"
        f"<tr><td>Tier</td><td><span class='pill {tier_cls}'>{_esc(result.tier_label)}</span></td></tr>"
        f"<tr><td>Cipher source</td><td><code>{_esc(result.cipher_source)}</code></td></tr>"
        f"<tr><td>PQC-hybrid key exchange</td><td>{_esc(pqc_status)}</td></tr>"
        "</tbody></table></div>"
        f"{triggers_html}"
        f"<div class='sec-h3'>Protocol / cipher summary</div>"
        f"<div>{versions_line}</div><div>{protocol_line}</div>"
        f"{cipher_config_line}"
        f"<div>{cipher_line}</div>{vs_line}"
        "<div class='sec-h3'>Certificate chain</div>"
        f"{_cert_findings_table(result)}"
        "<div class='sec-h3'>Findings</div>"
        f"{_findings_table(result)}"
        "</div>"
    )


# ── Full report assembly ──────────────────────────────────────────────────────────

def generate_html_report(
    results: List[PQCResult],
    endpoint_rows: List[SSLEndpointRow],
    output_dir: str,
    device_hostname: str = "",
    partitions_scanned: Optional[List[str]] = None,
    partitions_without_ssl_objects: Optional[List[str]] = None,
) -> Path:
    reports_dir = ensure_dir(Path(output_dir) / "reports")
    ordered = sorted(results, key=lambda r: r.score)
    ts = iso_timestamp()
    partitions_scanned = partitions_scanned or []
    partitions_without_ssl_objects = partitions_without_ssl_objects or []

    counts = {"PQC_VULNERABLE": 0, "CLASSICAL_WEAK": 0, "CLASSICAL_HARDENED": 0, "PQC_READY": 0}
    for r in ordered:
        counts[r.tier] = counts.get(r.tier, 0) + 1
    ready_count = counts.get("PQC_READY", 0)

    nav_items = [
        "<button type='button' class='nav-item active' data-view='endpoints-view'>TLS/SSL Endpoints</button>",
        "<button type='button' class='nav-item' data-view='summary-view'>PQC Posture Summary</button>",
        "<div class='nav-group-title'>SSL Profiles</div>",
    ]
    profile_templates = []
    for idx, r in enumerate(ordered, 1):
        section_id = f"profile-{idx}"
        tier_cls = _tier_css_class(r.tier)
        nav_items.append(
            f"<button type='button' class='nav-item nav-policy {tier_cls}' data-view='{section_id}'>"
            f"<span class='nav-policy-path'>{_esc(r.full_path)}</span>"
            f"<span class='nav-policy-meta'>{r.score:.1f} • {_esc(r.tier_label)} • {_esc(r.profile_type)}-ssl</span>"
            "</button>"
        )
        profile_templates.append(f"<template id='tpl-{section_id}'>{_profile_detail_html(r, section_id)}</template>")

    nav_items.append("<button type='button' class='nav-item' data-view='run-info-view'>Run Info</button>")

    run_info = (
        "<section id='run-info-view' class='view' role='region' aria-label='Run information'>"
        "<h2>Run Info</h2>"
        "<table class='results run-info-table'><tbody>"
        f"<tr><th>Device</th><td>{_esc(device_hostname or 'unknown')}</td></tr>"
        f"<tr><th>Generated</th><td>{_esc(ts)}</td></tr>"
        f"<tr><th>Partitions Scanned</th><td>{_esc(', '.join(partitions_scanned) or 'unknown')}</td></tr>"
        f"<tr><th>SSL Profiles Evaluated</th><td>{len(ordered)}</td></tr>"
        f"<tr><th>PQC-Hybrid Ready</th><td>{ready_count}</td></tr>"
        f"<tr><th>TLS/SSL Endpoint Rows</th><td>{len(endpoint_rows)}</td></tr>"
        "</tbody></table>"
        "</section>"
    )

    coverage_banner = ""
    if partitions_without_ssl_objects:
        coverage_banner = (
            "<div class='banner-info'>"
            f"<strong>{len(partitions_without_ssl_objects)} partition(s) had no client-ssl/server-ssl/certificate/virtual-server "
            f"objects in this run:</strong> {_esc(', '.join(partitions_without_ssl_objects))}. "
            "If SSL configuration is expected there, verify the authenticated account's "
            "Partition Access includes it — see Run Info for the full partition list scanned."
            "</div>"
        )

    html_doc = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>PQC Readiness Audit — Executive Report</title>"
        f"<style>{_EXEC_CSS}</style>"
        "</head><body>"
        "<div class='app'>"
        "<header class='title-pane' role='banner'>"
        "<h1>PQC Readiness Audit — Executive Report</h1>"
        "<div class='title-meta'>"
        f"<div><strong>Device:</strong> {_esc(device_hostname or 'unknown')}</div>"
        f"<div><strong>Generated:</strong> {_esc(ts)}</div>"
        f"<div><strong>Endpoints:</strong> {len(endpoint_rows)}</div>"
        f"<div><strong>PQC-Hybrid Ready:</strong> {ready_count}/{len(ordered)}</div>"
        "</div>"
        "</header>"
        "<div class='body-grid'>"
        "<nav class='sidebar' role='navigation' aria-label='Report navigation'>"
        "<h2>Navigation</h2>"
        f"<div class='nav-list'>{''.join(nav_items)}</div>"
        "</nav>"
        "<main class='main' role='main'>"
        f"{coverage_banner}"
        f"{_build_endpoints_section(endpoint_rows)}"
        f"{_build_summary_section(ordered)}"
        "<section id='detail-view' class='view' role='region' aria-label='SSL profile detail'></section>"
        f"{''.join(profile_templates)}"
        f"{run_info}"
        "</main>"
        "</div>"
        "</div>"
        "<div id='copy-toast' class='copy-toast' role='status' aria-live='polite'></div>"
        f"<script>{_EXEC_JS}</script>"
        "</body></html>"
    )

    filename = f"PQC_audit_{sanitize_filename(device_hostname or 'device')}_{ts.replace(':', '')}.html"
    out_path = reports_dir / filename
    out_path.write_text(html_doc, encoding="utf-8")
    _log.info("HTML report: %s", out_path)
    return out_path


# ── Styling ────────────────────────────────────────────────────────────────────────
# Palette/table/badge/nav conventions carried over from f5_aWAF_Policy_Audit's
# _DASHBOARD_CSS so both tools' reports read as one family.

_EXEC_CSS = """
*{box-sizing:border-box}
html,body{height:100%;margin:0;scroll-behavior:smooth}
body{font-family:Arial,Helvetica,sans-serif;background:#f7f7fb;color:#222}
.app{min-height:100vh;display:grid;grid-template-rows:auto 1fr}
.title-pane{background:#16213e;color:#fff;padding:12px 18px;border-bottom:1px solid #0f3460;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.title-pane h1{color:#fff;margin:0;font-size:1.2rem;font-weight:700}
.title-meta{font-size:.86rem;display:flex;gap:22px;flex-wrap:wrap;color:#cdd6e8}
.title-meta strong{color:#fff;font-weight:700}
.body-grid{min-height:0;display:grid;grid-template-columns:300px 1fr}
.sidebar{background:#fff;border-right:1px solid #d9dde5;padding:12px;overflow-y:auto}
.sidebar h2{margin:0 0 10px;font-size:1rem;color:#16213e;font-weight:700}
.main{overflow:auto;padding:18px}
.view{display:none}
.view.active{display:block}
.nav-list{display:flex;flex-direction:column;gap:6px}
.nav-group-title{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#7a8fa6;font-weight:700;padding:8px 4px 2px;margin-top:2px}
.nav-item{display:block;width:100%;text-align:left;padding:9px 10px;border:1px solid #d8deeb;border-radius:6px;background:#f8fafe;cursor:pointer;font:inherit;font-size:13px;color:#1f2b3d;transition:border-color .15s,box-shadow .15s,background .15s;appearance:none;-webkit-appearance:none}
.nav-item:hover{border-color:#5b77ad;box-shadow:0 0 0 2px rgba(15,52,96,.12)}
.nav-item.active{border-color:#0f3460;background:#e6edf7;box-shadow:0 0 0 2px rgba(15,52,96,.2);font-weight:700}
.nav-policy{display:flex;flex-direction:column;gap:3px}
.nav-policy-path{font-weight:600;word-break:break-all;font-size:13px}
.nav-policy-meta{font-size:11px;color:#5f6570}
.nav-item.active .nav-policy-meta{color:#2a4a7f}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700;white-space:nowrap}
h1{font-size:1.3rem;color:#1a1a2e;margin:0 0 12px}
h2{margin:16px 0 8px;color:#16213e}
.sec-h3{color:#0f3460;margin:14px 0 6px;font-size:1rem;font-weight:700}
table.results{border-collapse:collapse;width:100%;background:#fff;border:1px solid #ddd;font-size:13px}
table.results th,table.results td{padding:9px 10px;border-bottom:1px solid #eee;text-align:left;vertical-align:top}
table.results th{background:#0f3460;color:#fff;position:sticky;top:0}
table.results tbody tr:hover{background:#f3f6fc}
table.findings{width:100%;border-collapse:collapse;margin:8px 0;font-size:.9em}
table.findings th{background:#1a1a2e;color:#fff;padding:8px 10px;text-align:left}
table.findings td{padding:7px 10px;border-bottom:1px solid #e0e0e0;vertical-align:top}
table.findings tr:nth-child(even){background:#f9f9f9}
tr.tier-red{background:#f8d7da}
tr.tier-amber{background:#ffe5cc}
tr.tier-yellow{background:#fff3cd}
tr.tier-green{background:#d4edda}
.summary-bar{display:flex;gap:12px;margin:12px 0;font-weight:bold;flex-wrap:wrap}
.summary-bar span{padding:6px 10px;border-radius:4px;color:#fff}
.summary-bar .tier-red{background:#dc3545}
.summary-bar .tier-amber{background:#fd7e14}
.summary-bar .tier-yellow{background:#ffc107;color:#000}
.summary-bar .tier-green{background:#28a745}
.pill.tier-red{background:#dc3545;color:#fff}
.pill.tier-amber{background:#fd7e14;color:#fff}
.pill.tier-yellow{background:#ffc107;color:#000}
.pill.tier-green{background:#28a745;color:#fff}
.status-ball{display:inline-block;width:11px;height:11px;border-radius:50%;vertical-align:middle;box-shadow:0 0 0 1px rgba(0,0,0,.15) inset}
.status-ball.tier-red{background:#dc3545}
.status-ball.tier-amber{background:#fd7e14}
.status-ball.tier-yellow{background:#ffc107}
.status-ball.tier-green{background:#28a745}
.status-ball-unknown{background:#adb5bd}
.status-ball-label{font-size:11px;color:#555;vertical-align:middle;white-space:nowrap}
.legacy-policy-panel{margin-top:10px;border:1px solid #d9dfea;border-radius:6px;background:#fff;padding:12px 16px}
.meta-card{background:#f8fafe;border:1px solid #e6e9f0;border-radius:6px;padding:12px;margin:10px 0}
.meta-card table{border-collapse:collapse;width:100%}
.meta-card td{padding:4px 10px;vertical-align:top;font-size:13px}
.meta-card td:first-child{font-weight:700;color:#555;width:220px}
.muted{color:#5f6570;font-size:12.5px}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.92em}
/* ---- Toolbar / copy controls -------------------------------------------- */
.toolbar{display:flex;gap:10px;align-items:center;margin:10px 0 14px;flex-wrap:wrap}
.btn{cursor:pointer;border:1px solid #0f3460;background:#0f3460;color:#fff;padding:8px 16px;border-radius:5px;font-size:13px;font-weight:700;font-family:inherit}
.btn:hover{background:#16213e}
.filter-input{padding:8px 10px;border:1px solid #d9dfea;border-radius:4px;font-size:13px;width:300px;font-family:inherit}
.btn-row-copy{background:none;border:1px solid #b0b8cb;border-radius:4px;padding:4px 10px;font-size:12px;cursor:pointer;color:#0f3460;font-family:inherit;white-space:nowrap}
.btn-row-copy:hover{background:#e6edf7}
.expand-col{width:80px}
.table-scroll{overflow-x:auto;border-radius:6px}
.copy-toast{position:fixed;bottom:22px;right:22px;background:#16213e;color:#fff;padding:10px 18px;border-radius:6px;font-size:13px;box-shadow:0 4px 14px rgba(0,0,0,.25);opacity:0;pointer-events:none;transition:opacity .25s;z-index:999}
.copy-toast.show{opacity:1}
.banner-info{background:#fff3cd;border:1px solid #ffc107;border-radius:6px;padding:12px 16px;color:#7a5a00;margin-bottom:14px;font-size:13px}
"""

_EXEC_JS = r"""
(function(){
var navItems=document.querySelectorAll('.nav-item');
var views=document.querySelectorAll('.view');
var detail=document.getElementById('detail-view');

function setActive(viewId){
  navItems.forEach(function(item){item.classList.toggle('active',item.getAttribute('data-view')===viewId);});
  views.forEach(function(view){view.classList.toggle('active',view.id===viewId);});
}
function showView(viewId){
  if(viewId==='endpoints-view'||viewId==='summary-view'||viewId==='run-info-view'){
    detail.innerHTML='';
    setActive(viewId);
    var m=document.querySelector('.main');if(m)m.scrollTop=0;
    return;
  }
  var tpl=document.getElementById('tpl-'+viewId);
  if(!tpl){return;}
  detail.innerHTML=tpl.innerHTML;
  setActive('detail-view');
  navItems.forEach(function(item){item.classList.toggle('active',item.getAttribute('data-view')===viewId);});
  var m=document.querySelector('.main');if(m)m.scrollTop=0;
}
navItems.forEach(function(item){
  item.addEventListener('click', function(){showView(item.getAttribute('data-view'));});
});

/* ---- Clipboard export (TSV — pastes as columns in Excel/Sheets) --------- */
function cellText(cell){
  return (cell.textContent||'').replace(/\s+/g,' ').trim().replace(/\t/g,' ');
}
function rowToTSV(tr){
  return Array.from(tr.cells)
    .filter(function(c){return !c.classList.contains('no-export');})
    .map(cellText)
    .join('\t');
}
var toast=document.getElementById('copy-toast');
var toastTimer=null;
function showToast(msg){
  if(!toast)return;
  toast.textContent=msg;
  toast.classList.add('show');
  if(toastTimer)clearTimeout(toastTimer);
  toastTimer=setTimeout(function(){toast.classList.remove('show');},1800);
}
function copyText(text){
  function fallback(){
    var ta=document.createElement('textarea');
    ta.value=text;
    ta.style.position='fixed';
    ta.style.opacity='0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try{document.execCommand('copy');}catch(e){}
    document.body.removeChild(ta);
    showToast('Copied to clipboard');
  }
  if(window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(function(){showToast('Copied to clipboard');}, fallback);
  } else {
    fallback();
  }
}
document.addEventListener('click', function(ev){
  var rowBtn=ev.target.closest('.btn-row-copy');
  if(rowBtn){
    var tr=rowBtn.closest('tr');
    if(tr){copyText(rowToTSV(tr));}
    return;
  }
  var tableBtn=ev.target.closest('.btn-copy-table');
  if(tableBtn){
    var table=document.getElementById(tableBtn.getAttribute('data-table'));
    if(!table)return;
    var lines=[];
    var headRow=table.tHead && table.tHead.rows[0];
    if(headRow)lines.push(rowToTSV(headRow));
    var body=table.tBodies[0];
    if(body){
      Array.from(body.rows).forEach(function(tr){
        if(tr.style.display==='none')return;
        lines.push(rowToTSV(tr));
      });
    }
    copyText(lines.join('\n'));
  }
});

/* ---- Endpoint table filter ------------------------------------------------ */
var filterInput=document.getElementById('endpoint-filter');
if(filterInput){
  filterInput.addEventListener('input', function(){
    var q=filterInput.value.trim().toLowerCase();
    var table=document.getElementById('endpoint-table');
    if(!table||!table.tBodies[0])return;
    Array.from(table.tBodies[0].rows).forEach(function(tr){
      var text=tr.textContent.toLowerCase();
      tr.style.display=(!q||text.indexOf(q)!==-1)?'':'none';
    });
  });
}
})();
"""
