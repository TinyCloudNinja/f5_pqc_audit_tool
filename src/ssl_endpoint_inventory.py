"""
TLS/SSL endpoint inventory — the executive-facing "what is actually
terminating/re-encrypting TLS, and with what certificate" view.

A single BIG-IP virtual server can carry multiple client-ssl profiles
(SNI — multiple certs/keys served by one VS) and multiple server-ssl
profiles (re-encryption to different backend pools). This module expands
that into one row per (virtual server, client-ssl profile, certificate)
combination so every cert actually served by an endpoint gets its own
line, rather than collapsing a multi-cert VS into a single ambiguous row.

Cipher configuration (Cipher String vs. Cipher Group) and enabled TLS/SSL
versions are reported for both the client-ssl and server-ssl side of each
row — TMOS lets Cipher String and Cipher Group be configured independently
(whichever is actually set governs; the other reads "none"), so both raw
settings are shown rather than only whichever one is "active".
"""
from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import crypto_inventory as inv
from .pqc_auditor import (
    _classify_cipher_group,
    _enabled_protocol_versions,
    _parse_tmos_cert_expiration,
    _tmos_version_tuple,
)
from .utils import get_logger, tmos_is_unset

_log = get_logger("ssl_endpoint_inventory")

_UNKNOWN = "Unknown — not reported by API"


@dataclass
class SSLEndpointRow:
    vs_name: str
    vs_partition: str
    vs_full_path: str
    virtual_ip: str
    service_port: str

    client_ssl_profile: str
    client_tls_versions: str
    client_cipher_string: str
    client_cipher_group: str
    client_pqc_status: str

    server_ssl_profiles: str
    server_tls_versions: str
    server_cipher_strings: str
    server_cipher_groups: str
    server_pqc_status: str

    cert_ref: str
    cert_subject: str
    cert_san: str
    cert_expiration: str
    cert_days_remaining: str

    # Sourced from the same PQCResult the profile-detail view/summary table
    # use (pqc_auditor.audit_device output) — not re-derived here, so the
    # status ball always agrees with that profile's actual posture score/tier.
    # Reflects the client-ssl profile when one is attached (the TLS
    # termination point most reviewers care about), else the server-ssl
    # profile for a server-ssl-only row. "UNKNOWN" when no `results` were
    # supplied to build_ssl_endpoint_rows().
    compliance_tier: str = "UNKNOWN"
    compliance_label: str = "Not scored"


# ── Destination parsing ────────────────────────────────────────────────────────

def parse_destination(destination: str) -> tuple:
    """
    Split a BIG-IP virtual server `destination` value into (ip, port).

    TMOS formats observed:
      "/Common/10.1.1.5:443"            IPv4, ":" before port
      "/Common/10.1.1.5%1:443"          IPv4 + route domain
      "/Common/2001:db8::5.443"         IPv6, "." before port (":" would be
                                         ambiguous inside an IPv6 address)
      "/Common/2001:db8::5%1.443"       IPv6 + route domain

    A destination can also reference a named virtual-address object
    instead of a literal IP; that name is returned as-is (best effort —
    resolving it to the underlying IP would need an extra API call this
    function doesn't make).
    """
    dest = str(destination or "").strip()
    if not dest or dest == "—":
        return "unknown", "unknown"

    tail = dest.rstrip("/").split("/")[-1]
    if not tail:
        return "unknown", "unknown"

    # More than one colon in the address portion means IPv6 — BIG-IP then
    # separates the port with "." instead of ":" to avoid ambiguity.
    # (A bare IPv4-or-hostname:port destination has exactly one colon.)
    if tail.count(":") > 1:
        ip_part, sep, port_part = tail.rpartition(".")
    else:
        ip_part, sep, port_part = tail.rpartition(":")

    if not sep:
        return tail.split("%")[0], "unknown"

    ip_part = ip_part.split("%")[0]
    return ip_part or "unknown", port_part or "unknown"


# ── Cert / cipher / protocol helpers ─────────────────────────────────────────────

def _display(value) -> str:
    """TMOS reports an unset optional field as the literal string "none"."""
    return value if not tmos_is_unset(value) else "—"


def _cipher_string_display(profile: Dict) -> str:
    return _display(profile.get("ciphers"))


def _cipher_group_display(profile: Dict) -> str:
    return _display(profile.get("cipherGroup"))


def _tls_versions_display(profile: Dict) -> str:
    enabled, method = _enabled_protocol_versions(profile)
    if method == "unknown":
        return "Unknown — not reported by API"
    return ", ".join(enabled) if enabled else "None enabled"


def _cert_expiration_display(cert_obj: Optional[Dict]) -> tuple:
    """Returns (expiration_date_display, days_remaining_display)."""
    if not cert_obj:
        return _UNKNOWN, _UNKNOWN
    api_raw = cert_obj.get("apiRawValues") or {}
    expiration_raw = api_raw.get("expiration") or cert_obj.get("expiration")
    exp_dt = _parse_tmos_cert_expiration(expiration_raw)
    if exp_dt is None:
        return _UNKNOWN, _UNKNOWN
    days = (exp_dt - datetime.now(timezone.utc)).days
    days_display = f"EXPIRED {abs(days)} day(s) ago" if days < 0 else str(days)
    return exp_dt.strftime("%Y-%m-%d"), days_display


def _pqc_status_display(profile: Dict, cipher_group_index: Dict[str, Dict], cipher_rule_index: Dict[str, Dict]) -> str:
    """
    Summarizes PQC-hybrid key exchange readiness for one profile, per the
    F5 PQC configuration guidance (K000161408 | K000149577 | K000157923):
    PQC is configured exclusively via a Cipher Rule's dh-groups, resolved
    through the profile's Cipher Group, and requires TLS 1.3 to actually
    negotiate — a hybrid group configured with TLS 1.3 disabled is
    non-functional.
    """
    cipher_group_path = profile.get("cipherGroup")
    if tmos_is_unset(cipher_group_path):
        return "Not configured (no cipher group)"
    group = cipher_group_index.get(cipher_group_path)
    if not group:
        return "Unknown — cipher group not resolved"

    tmos_version = _tmos_version_tuple(profile)
    group_eval = _classify_cipher_group(group, cipher_rule_index, tmos_version)
    if not group_eval.pqc_hybrid_detected:
        return "No PQC-hybrid group in dh-groups"

    protocols_enabled, _ = _enabled_protocol_versions(profile)
    if "TLSv1.3" not in protocols_enabled:
        return "Configured but inactive (TLS 1.3 disabled)"
    if group_eval.pqc_hybrid_deprecated_only:
        status = "Active — deprecated group (X25519KYBER768, migrate to ML-KEM)"
    else:
        status = "Active (ML-KEM / FIPS 203)"
    if group_eval.dh_group_order_issue:
        status += " — DH-group order bug present (K000161411)"
    return status


def _matched_profiles(refs: List[Dict], vs_partition: str, index: Dict[str, Dict]) -> List[Dict]:
    matched = []
    for ref in refs:
        full_path = inv.vs_profile_full_path(ref, default_partition=vs_partition)
        profile = index.get(full_path)
        if profile:
            matched.append(profile)
    return matched


def _index_results_by_profile(results) -> Dict[tuple, "object"]:
    """Keyed by (full_path, profile_type) — a client-ssl and server-ssl
    profile can share the same fullPath string if they happen to share a
    name, so profile_type disambiguates."""
    return {(r.full_path, r.profile_type): r for r in (results or [])}


def _compliance_from_result(result) -> tuple:
    """Returns (tier, label) for a resolved PQCResult, or the "not scored"
    default when no result was found (e.g. `results` wasn't passed in)."""
    if result is None:
        return "UNKNOWN", "Not scored"
    return result.tier, result.tier_label


# ── Row construction ──────────────────────────────────────────────────────────────

def build_ssl_endpoint_rows(bundle: "inv.CryptoDiscoveryBundle", results=None) -> List[SSLEndpointRow]:
    """
    One row per (virtual server, client-ssl profile, certificate) triple.

    `results` (optional): the `pqc_auditor.audit_device()` output for the
    same bundle. When supplied, each row's `compliance_tier`/
    `compliance_label` reflect that profile's actual computed posture tier
    (single source of truth — not re-derived from display strings here),
    so the status ball always agrees with the profile-detail view. Omit it
    to get rows with `compliance_tier="UNKNOWN"` (e.g. for callers that
    only need the raw inventory, not a compliance view).
    Virtual servers with no client-ssl or server-ssl profile attached at
    all are excluded — this table is specifically the TLS/SSL endpoint
    inventory, not a full VS inventory.
    """
    rows: List[SSLEndpointRow] = []
    results_index = _index_results_by_profile(results)

    for vs in bundle.virtual_servers:
        vs_name = str(vs.get("name") or "unknown")
        vs_partition = str(vs.get("partition") or "Common")
        vs_full = str(vs.get("fullPath") or f"/{vs_partition}/{vs_name}")

        client_refs, server_refs = inv.vs_ssl_profile_refs(vs)
        matched_client = _matched_profiles(client_refs, vs_partition, bundle.client_ssl_index)
        matched_server = _matched_profiles(server_refs, vs_partition, bundle.server_ssl_index)

        if not matched_client and not matched_server:
            continue

        virtual_ip, port = parse_destination(vs.get("destination", ""))
        server_names = "; ".join(p.get("name", "unknown") for p in matched_server) or "—"
        server_tls_versions = "; ".join(_tls_versions_display(p) for p in matched_server) or "—"
        server_cipher_strings = "; ".join(_cipher_string_display(p) for p in matched_server) or "—"
        server_cipher_groups = "; ".join(_cipher_group_display(p) for p in matched_server) or "—"
        server_pqc_status = "; ".join(
            _pqc_status_display(p, bundle.cipher_group_index, bundle.cipher_rule_index) for p in matched_server
        ) or "—"

        if matched_client:
            for profile in matched_client:
                client_tls_versions = _tls_versions_display(profile)
                client_cipher_string = _cipher_string_display(profile)
                client_cipher_group = _cipher_group_display(profile)
                client_pqc_status = _pqc_status_display(profile, bundle.cipher_group_index, bundle.cipher_rule_index)
                client_full_path = profile.get("fullPath", profile.get("name", "unknown"))
                tier, label = _compliance_from_result(results_index.get((client_full_path, "client")))

                chain = profile.get("certKeyChain") or []
                if not isinstance(chain, list) or not chain:
                    # Older TMOS versions / simpler configs may only
                    # populate the profile-level `cert` field rather than
                    # certKeyChain.
                    top_level_cert = profile.get("cert")
                    if not tmos_is_unset(top_level_cert):
                        chain = [{"name": "default", "cert": top_level_cert}]
                if not chain:
                    rows.append(SSLEndpointRow(
                        vs_name, vs_partition, vs_full, virtual_ip, port,
                        profile.get("name", "unknown"), client_tls_versions,
                        client_cipher_string, client_cipher_group, client_pqc_status,
                        server_names, server_tls_versions, server_cipher_strings, server_cipher_groups, server_pqc_status,
                        "—", "No certificate configured", "No certificate configured", "—", "—",
                        compliance_tier=tier, compliance_label=label,
                    ))
                    continue
                for entry in chain:
                    cert_ref = str(entry.get("cert", ""))
                    cert_obj = inv.lookup_cert(bundle.cert_index, cert_ref)
                    subject = inv.compose_cert_subject(cert_obj)
                    san = inv.extract_cert_san(cert_obj)
                    expiration, days_remaining = _cert_expiration_display(cert_obj)
                    rows.append(SSLEndpointRow(
                        vs_name, vs_partition, vs_full, virtual_ip, port,
                        profile.get("name", "unknown"), client_tls_versions,
                        client_cipher_string, client_cipher_group, client_pqc_status,
                        server_names, server_tls_versions, server_cipher_strings, server_cipher_groups, server_pqc_status,
                        entry.get("name", "default"), subject, san, expiration, days_remaining,
                        compliance_tier=tier, compliance_label=label,
                    ))
        else:
            # Server-ssl only: no client-side TLS termination on this VS
            # (e.g. an internal re-encryption-only path). Uncommon but valid.
            server_result = None
            if matched_server:
                first_server_path = matched_server[0].get("fullPath", matched_server[0].get("name", "unknown"))
                server_result = results_index.get((first_server_path, "server"))
            tier, label = _compliance_from_result(server_result)
            rows.append(SSLEndpointRow(
                vs_name, vs_partition, vs_full, virtual_ip, port,
                "—", "—", "—", "—", "—",
                server_names, server_tls_versions, server_cipher_strings, server_cipher_groups, server_pqc_status,
                "—", "—", "—", "—", "—",
                compliance_tier=tier, compliance_label=label,
            ))

    rows.sort(key=lambda r: (r.vs_partition.lower(), r.vs_name.lower(), r.client_ssl_profile.lower()))
    _log.info("Built %d SSL endpoint row(s) from %d virtual server(s).", len(rows), len(bundle.virtual_servers))
    return rows
