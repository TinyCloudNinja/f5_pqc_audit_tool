from datetime import datetime, timedelta, timezone

from src.crypto_inventory import CryptoDiscoveryBundle
from src.pqc_auditor import PQCResult
from src.ssl_endpoint_inventory import build_ssl_endpoint_rows, parse_destination


# ── Destination parsing ───────────────────────────────────────────────────────────

def test_parse_destination_ipv4():
    assert parse_destination("/Common/10.1.1.5:443") == ("10.1.1.5", "443")


def test_parse_destination_ipv4_with_route_domain():
    assert parse_destination("/Common/10.1.1.5%1:443") == ("10.1.1.5", "443")


def test_parse_destination_ipv6():
    assert parse_destination("/Common/2001:db8::5.443") == ("2001:db8::5", "443")


def test_parse_destination_ipv6_with_route_domain():
    assert parse_destination("/Common/2001:db8::5%1.443") == ("2001:db8::5", "443")


def test_parse_destination_empty():
    assert parse_destination("") == ("unknown", "unknown")


def test_parse_destination_no_port():
    ip, port = parse_destination("/Common/some-vaddr-name")
    assert ip == "some-vaddr-name"
    assert port == "unknown"


# ── Row construction ──────────────────────────────────────────────────────────────

def _vs(name, destination, profiles):
    return {
        "name": name,
        "partition": "Common",
        "fullPath": f"/Common/{name}",
        "destination": destination,
        "profilesReference": {"items": profiles},
    }


def test_endpoint_row_built_for_client_and_server_ssl():
    vs = _vs("app1-vs", "/Common/10.1.1.5:443", [
        {"name": "my-clientssl", "fullPath": "/Common/my-clientssl", "context": "clientside"},
        {"name": "my-serverssl", "fullPath": "/Common/my-serverssl", "context": "serverside"},
        {"name": "tcp", "fullPath": "/Common/tcp", "context": "all"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/my-clientssl": {
                "name": "my-clientssl", "fullPath": "/Common/my-clientssl",
                "ciphers": "ECDHE-RSA-AES128-GCM-SHA256",
                "certKeyChain": [{"name": "default", "cert": "/Common/mycert.crt"}],
            },
        },
        server_ssl_index={
            "/Common/my-serverssl": {"name": "my-serverssl", "fullPath": "/Common/my-serverssl", "ciphers": "DEFAULT"},
        },
        cert_index={
            "/Common/mycert.crt": {
                "subject": "CN=example.com",
                "subjectAlternativeName": "DNS:example.com, DNS:www.example.com",
            },
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    row = rows[0]
    assert row.vs_name == "app1-vs"
    assert row.virtual_ip == "10.1.1.5"
    assert row.service_port == "443"
    assert row.client_ssl_profile == "my-clientssl"
    assert row.client_cipher_string == "ECDHE-RSA-AES128-GCM-SHA256"
    assert row.client_cipher_group == "—"
    assert row.server_ssl_profiles == "my-serverssl"
    assert row.server_cipher_strings == "DEFAULT"
    assert row.server_cipher_groups == "—"
    assert row.cert_subject == "CN=example.com"
    assert "www.example.com" in row.cert_san


def test_vs_with_no_ssl_profiles_is_excluded():
    vs = _vs("plaintext-vs", "/Common/10.1.1.6:80", [
        {"name": "tcp", "fullPath": "/Common/tcp", "context": "all"},
    ])
    bundle = CryptoDiscoveryBundle(virtual_servers=[vs])
    assert build_ssl_endpoint_rows(bundle) == []


def test_multiple_certs_in_chain_produce_multiple_rows():
    vs = _vs("dual-cert-vs", "/Common/10.1.1.7:443", [
        {"name": "dual-clientssl", "fullPath": "/Common/dual-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/dual-clientssl": {
                "name": "dual-clientssl", "fullPath": "/Common/dual-clientssl",
                "ciphers": "ECDHE-RSA-AES128-GCM-SHA256",
                "certKeyChain": [
                    {"name": "rsa", "cert": "/Common/rsa.crt"},
                    {"name": "ecdsa", "cert": "/Common/ecdsa.crt"},
                ],
            },
        },
        cert_index={
            "/Common/rsa.crt": {"subject": "CN=example.com (RSA)"},
            "/Common/ecdsa.crt": {"subject": "CN=example.com (ECDSA)"},
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 2
    subjects = {r.cert_subject for r in rows}
    assert subjects == {"CN=example.com (RSA)", "CN=example.com (ECDSA)"}


def test_missing_cert_metadata_reports_unknown_not_blank():
    vs = _vs("nometa-vs", "/Common/10.1.1.8:443", [
        {"name": "nometa-clientssl", "fullPath": "/Common/nometa-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/nometa-clientssl": {
                "name": "nometa-clientssl", "fullPath": "/Common/nometa-clientssl",
                "certKeyChain": [{"name": "default", "cert": "/Common/nometa.crt"}],
            },
        },
        cert_index={},  # cert not returned by the API for this TMOS version
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert "Unknown" in rows[0].cert_subject
    assert "Unknown" in rows[0].cert_san


# ── Regression: real BIG-IP 17.5.1.5 API captures ────────────────────────────────
#
# TMOS represents an unset cipherGroup as the literal string "none", which
# is truthy in Python — this previously showed as "[Cipher Group] none" in
# the endpoint table instead of falling through to the real ciphers value.

def test_server_ssl_with_none_cipher_group_shows_ciphers_not_literal_none():
    vs = _vs("app-vs", "/Common/10.1.1.9:443", [
        {"name": "app-clientssl", "fullPath": "/Common/app-clientssl", "context": "clientside"},
        {"name": "serverssl", "fullPath": "/Common/serverssl", "context": "serverside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/app-clientssl": {
                "name": "app-clientssl", "fullPath": "/Common/app-clientssl",
                "cipherGroup": "/Common/PQC", "ciphers": "none",
                "certKeyChain": [{"name": "default", "cert": "/Common/my-selfsigned-cert"}],
            },
        },
        server_ssl_index={
            "/Common/serverssl": {
                "name": "serverssl", "fullPath": "/Common/serverssl",
                "cipherGroup": "none", "ciphers": "DEFAULT",
            },
        },
        cert_index={
            "/Common/my-selfsigned-cert.crt": {"subject": "CN=app.example.com"},
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    row = rows[0]
    assert row.client_cipher_group == "/Common/PQC"
    assert row.client_cipher_string == "—"
    assert row.server_cipher_groups == "—"  # not the literal "none"
    assert row.server_cipher_strings == "DEFAULT"
    # Cert reference has no ".crt" suffix; the index entry does — lookup_cert bridges that.
    assert row.cert_subject == "CN=app.example.com"


def test_client_ssl_falls_back_to_top_level_cert_when_no_cert_key_chain():
    vs = _vs("legacy-vs", "/Common/10.1.1.10:443", [
        {"name": "legacy-clientssl", "fullPath": "/Common/legacy-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/legacy-clientssl": {
                "name": "legacy-clientssl", "fullPath": "/Common/legacy-clientssl",
                "cert": "/Common/legacy-cert", "ciphers": "DEFAULT",
                # no certKeyChain key at all
            },
        },
        cert_index={"/Common/legacy-cert": {"subject": "CN=legacy.example.com"}},
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert rows[0].cert_subject == "CN=legacy.example.com"


# ── TLS version reporting ────────────────────────────────────────────────────────

def test_endpoint_row_reports_enabled_tls_versions_for_both_sides():
    vs = _vs("versions-vs", "/Common/10.1.1.11:443", [
        {"name": "hardened-clientssl", "fullPath": "/Common/hardened-clientssl", "context": "clientside"},
        {"name": "loose-serverssl", "fullPath": "/Common/loose-serverssl", "context": "serverside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/hardened-clientssl": {
                "name": "hardened-clientssl", "fullPath": "/Common/hardened-clientssl",
                "tmOptions": "{ dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }",
                "ciphers": "DEFAULT",
            },
        },
        server_ssl_index={
            "/Common/loose-serverssl": {
                "name": "loose-serverssl", "fullPath": "/Common/loose-serverssl",
                "tmOptions": "{ dont-insert-empty-fragments }",  # nothing disabled
                "ciphers": "DEFAULT",
            },
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    row = rows[0]
    assert row.client_tls_versions == "TLSv1.2, TLSv1.3"
    assert row.server_tls_versions == "SSLv3, TLSv1.0, TLSv1.1, TLSv1.2, TLSv1.3"


def test_endpoint_row_tls_versions_unknown_when_undetectable():
    vs = _vs("unknown-tls-vs", "/Common/10.1.1.12:443", [
        {"name": "opaque-clientssl", "fullPath": "/Common/opaque-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/opaque-clientssl": {"name": "opaque-clientssl", "fullPath": "/Common/opaque-clientssl"},
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert "Unknown" in rows[0].client_tls_versions


# ── Certificate subject composition + expiration reporting ──────────────────────

def test_cert_subject_composed_from_real_crypto_cert_shape():
    vs = _vs("real-shape-vs", "/Common/10.1.1.13:443", [
        {"name": "real-clientssl", "fullPath": "/Common/real-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/real-clientssl": {
                "name": "real-clientssl", "fullPath": "/Common/real-clientssl",
                "certKeyChain": [{"name": "default", "cert": "/Common/my-selfsigned-cert"}],
            },
        },
        cert_index={
            "/Common/my-selfsigned-cert": {
                "commonName": "ltm.siteb.f5demo.com",
                "organization": "F5 Government Solutions llc",
                "ou": "Lab",
                "state": "VA",
                "country": "US",
                "emailAddress": "b.vinson@f5.com",
                "subjectAlternativeName": "DNS:www.f5demo.com",
                "apiRawValues": {"expiration": "Jul  3 15:14:03 2027 GMT"},
            },
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    row = rows[0]
    assert row.cert_subject == (
        "CN=ltm.siteb.f5demo.com, O=F5 Government Solutions llc, OU=Lab, "
        "ST=VA, C=US, emailAddress=b.vinson@f5.com"
    )
    assert row.cert_san == "DNS:www.f5demo.com"
    assert row.cert_expiration == "2027-07-03"
    assert row.cert_days_remaining.lstrip("-").isdigit() or row.cert_days_remaining.isdigit()


def test_cert_expiration_shows_expired_label_for_past_dates():
    past = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%b %d %H:%M:%S %Y GMT")
    vs = _vs("expired-vs", "/Common/10.1.1.14:443", [
        {"name": "expired-clientssl", "fullPath": "/Common/expired-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/expired-clientssl": {
                "name": "expired-clientssl", "fullPath": "/Common/expired-clientssl",
                "certKeyChain": [{"name": "default", "cert": "/Common/expired-cert"}],
            },
        },
        cert_index={
            "/Common/expired-cert": {"commonName": "expired.example.com", "apiRawValues": {"expiration": past}},
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert "EXPIRED" in rows[0].cert_days_remaining


# ── PQC hybrid status reporting ──────────────────────────────────────────────────
#
# Uses the real /mgmt/tm/ltm/cipher/rule + cipher/group shapes (PQC_CipherGroup
# -> PQC_CipherRule, correctly-ordered dh-groups; PQC -> PQC rule, buggy order).

_REAL_PQC_CIPHER_RULE = {
    "name": "PQC", "partition": "Common", "fullPath": "/Common/PQC",
    "cipher": "DEFAULT", "dhGroups": "X25519MLKEM768:DEFAULT", "signatureAlgorithms": "DEFAULT",
}
_REAL_PQC_CIPHERRULE_CORRECT = {
    "name": "PQC_CipherRule", "partition": "Common", "fullPath": "/Common/PQC_CipherRule",
    "cipher": "DEFAULT", "dhGroups": "X25519:X25519MLKEM768", "signatureAlgorithms": "DEFAULT",
}
_REAL_PQC_CIPHER_GROUP = {
    "name": "PQC", "partition": "Common", "fullPath": "/Common/PQC",
    "allow": [{"name": "PQC", "partition": "Common"}],
}
_REAL_PQC_CIPHERGROUP_CORRECT = {
    "name": "PQC_CipherGroup", "partition": "Common", "fullPath": "/Common/PQC_CipherGroup",
    "allow": [{"name": "PQC_CipherRule", "partition": "Common"}],
}


def test_pqc_status_active_when_hybrid_group_and_tls13_enabled():
    vs = _vs("pqc-active-vs", "/Common/10.1.1.20:443", [
        {"name": "pqc-clientssl", "fullPath": "/Common/pqc-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/pqc-clientssl": {
                "name": "pqc-clientssl", "fullPath": "/Common/pqc-clientssl",
                "cipherGroup": "/Common/PQC_CipherGroup", "ciphers": "none",
                "tmOptions": "{ no-sslv3 no-tlsv1 no-tlsv1.1 }",
            },
        },
        cipher_group_index={"/Common/PQC_CipherGroup": _REAL_PQC_CIPHERGROUP_CORRECT},
        cipher_rule_index={
            "/Common/PQC_CipherRule": _REAL_PQC_CIPHERRULE_CORRECT,
            "/Common/PQC": _REAL_PQC_CIPHER_RULE,
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert rows[0].client_pqc_status == "Active (ML-KEM / FIPS 203)"


def test_pqc_status_inactive_when_tls13_disabled():
    vs = _vs("pqc-inactive-vs", "/Common/10.1.1.21:443", [
        {"name": "pqc-inactive-clientssl", "fullPath": "/Common/pqc-inactive-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/pqc-inactive-clientssl": {
                "name": "pqc-inactive-clientssl", "fullPath": "/Common/pqc-inactive-clientssl",
                "cipherGroup": "/Common/PQC_CipherGroup", "ciphers": "none",
                "tmOptions": "{ no-tlsv1.3 }",
            },
        },
        cipher_group_index={"/Common/PQC_CipherGroup": _REAL_PQC_CIPHERGROUP_CORRECT},
        cipher_rule_index={"/Common/PQC_CipherRule": _REAL_PQC_CIPHERRULE_CORRECT},
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert rows[0].client_pqc_status == "Configured but inactive (TLS 1.3 disabled)"


def test_pqc_status_flags_dh_order_bug_from_real_buggy_rule():
    vs = _vs("pqc-buggy-vs", "/Common/10.1.1.22:443", [
        {"name": "pqc-buggy-clientssl", "fullPath": "/Common/pqc-buggy-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/pqc-buggy-clientssl": {
                "name": "pqc-buggy-clientssl", "fullPath": "/Common/pqc-buggy-clientssl",
                "cipherGroup": "/Common/PQC", "ciphers": "none",
                "tmOptions": "{ }",  # TLS 1.2 still enabled
            },
        },
        cipher_group_index={"/Common/PQC": _REAL_PQC_CIPHER_GROUP},
        cipher_rule_index={"/Common/PQC": _REAL_PQC_CIPHER_RULE},
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert "DH-group order bug" in rows[0].client_pqc_status


def test_pqc_status_not_configured_when_no_cipher_group():
    vs = _vs("no-pqc-vs", "/Common/10.1.1.23:443", [
        {"name": "classical-clientssl", "fullPath": "/Common/classical-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/classical-clientssl": {
                "name": "classical-clientssl", "fullPath": "/Common/classical-clientssl",
                "cipherGroup": "none", "ciphers": "DEFAULT",
            },
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert rows[0].client_pqc_status == "Not configured (no cipher group)"


def test_cert_expiration_unknown_when_no_expiration_field():
    vs = _vs("noexp-vs", "/Common/10.1.1.15:443", [
        {"name": "noexp-clientssl", "fullPath": "/Common/noexp-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/noexp-clientssl": {
                "name": "noexp-clientssl", "fullPath": "/Common/noexp-clientssl",
                "certKeyChain": [{"name": "default", "cert": "/Common/noexp-cert"}],
            },
        },
        cert_index={"/Common/noexp-cert": {"commonName": "noexp.example.com"}},
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert "Unknown" in rows[0].cert_expiration
    assert "Unknown" in rows[0].cert_days_remaining


# ── Compliance status ball (joins the row to its real PQCResult) ────────────────

def test_compliance_unknown_when_no_results_supplied():
    vs = _vs("noresults-vs", "/Common/10.1.1.30:443", [
        {"name": "noresults-clientssl", "fullPath": "/Common/noresults-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/noresults-clientssl": {"name": "noresults-clientssl", "fullPath": "/Common/noresults-clientssl"},
        },
    )

    rows = build_ssl_endpoint_rows(bundle)

    assert len(rows) == 1
    assert rows[0].compliance_tier == "UNKNOWN"
    assert rows[0].compliance_label == "Not scored"


def test_compliance_reflects_matching_client_ssl_pqc_result():
    vs = _vs("scored-vs", "/Common/10.1.1.31:443", [
        {"name": "scored-clientssl", "fullPath": "/Common/scored-clientssl", "context": "clientside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={
            "/Common/scored-clientssl": {"name": "scored-clientssl", "fullPath": "/Common/scored-clientssl"},
        },
    )
    result = PQCResult(
        name="scored-clientssl", full_path="/Common/scored-clientssl",
        partition="Common", profile_type="client",
    )
    result.tier = "PQC_VULNERABLE"
    result.tier_label = "Vulnerable — Review Now"

    rows = build_ssl_endpoint_rows(bundle, results=[result])

    assert len(rows) == 1
    assert rows[0].compliance_tier == "PQC_VULNERABLE"
    assert rows[0].compliance_label == "Vulnerable — Review Now"


def test_compliance_reflects_server_ssl_result_when_no_client_ssl_attached():
    vs = _vs("server-only-vs", "/Common/10.1.1.32:443", [
        {"name": "server-only-serverssl", "fullPath": "/Common/server-only-serverssl", "context": "serverside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        server_ssl_index={
            "/Common/server-only-serverssl": {"name": "server-only-serverssl", "fullPath": "/Common/server-only-serverssl"},
        },
    )
    result = PQCResult(
        name="server-only-serverssl", full_path="/Common/server-only-serverssl",
        partition="Common", profile_type="server",
    )
    result.tier = "PQC_READY"
    result.tier_label = "PQC-Hybrid Ready"

    rows = build_ssl_endpoint_rows(bundle, results=[result])

    assert len(rows) == 1
    assert rows[0].client_ssl_profile == "—"
    assert rows[0].compliance_tier == "PQC_READY"
    assert rows[0].compliance_label == "PQC-Hybrid Ready"


def test_compliance_disambiguates_client_and_server_results_sharing_a_full_path():
    # A client-ssl and server-ssl profile can coincidentally share a
    # fullPath string (same partition + name, different profile type) —
    # the (full_path, profile_type) key must not conflate them.
    vs = _vs("shared-name-vs", "/Common/10.1.1.33:443", [
        {"name": "shared", "fullPath": "/Common/shared", "context": "clientside"},
        {"name": "shared", "fullPath": "/Common/shared", "context": "serverside"},
    ])
    bundle = CryptoDiscoveryBundle(
        virtual_servers=[vs],
        client_ssl_index={"/Common/shared": {"name": "shared", "fullPath": "/Common/shared"}},
        server_ssl_index={"/Common/shared": {"name": "shared", "fullPath": "/Common/shared"}},
    )
    client_result = PQCResult(name="shared", full_path="/Common/shared", partition="Common", profile_type="client")
    client_result.tier = "PQC_VULNERABLE"
    client_result.tier_label = "Vulnerable — Review Now"
    server_result = PQCResult(name="shared", full_path="/Common/shared", partition="Common", profile_type="server")
    server_result.tier = "PQC_READY"
    server_result.tier_label = "PQC-Hybrid Ready"

    rows = build_ssl_endpoint_rows(bundle, results=[client_result, server_result])

    assert len(rows) == 1
    # The row's status ball reflects the client-ssl side, per docstring.
    assert rows[0].compliance_tier == "PQC_VULNERABLE"
