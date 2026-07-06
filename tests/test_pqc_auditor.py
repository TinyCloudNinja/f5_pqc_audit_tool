from src.crypto_inventory import lookup_cert
from src.pqc_auditor import (
    _classify_cert,
    _classify_cipher_string,
    _enabled_legacy_protocols,
    _enabled_protocol_versions,
    _parse_tmos_option_set,
    score_ssl_profile,
)


# ── Protocol detection ───────────────────────────────────────────────────────────
#
# Real BIG-IP 17.5.1.5 client-ssl/server-ssl GET responses (captured via
# Postman against a live device) confirmed the field is `tmOptions` — a
# tmsh-style curly-brace *string*, not a JSON array named `options`. A
# plain JSON `options` array is still accepted as a fallback for other
# TMOS versions/endpoints, but tmOptions is the primary, confirmed shape.

def test_parse_tmos_option_set_curly_brace_string():
    assert _parse_tmos_option_set("{ dont-insert-empty-fragments no-sslv3 no-tlsv1 }") == {
        "dont-insert-empty-fragments", "no-sslv3", "no-tlsv1",
    }


def test_parse_tmos_option_set_list_fallback():
    assert _parse_tmos_option_set(["no-sslv3", "no-tlsv1"]) == {"no-sslv3", "no-tlsv1"}


def test_parse_tmos_option_set_absent_is_none():
    assert _parse_tmos_option_set(None) is None


def test_legacy_protocols_tmoptions_string_all_disabled():
    profile = {"tmOptions": "{ dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }"}
    legacy, method = _enabled_legacy_protocols(profile)
    assert legacy == []
    assert method == "tmoptions"


def test_legacy_protocols_tmoptions_string_sslv3_enabled():
    profile = {"tmOptions": "{ dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }"}
    legacy, method = _enabled_legacy_protocols(profile)
    assert "ssl3" in legacy
    assert method == "tmoptions"


def test_legacy_protocols_options_list_fallback_all_disabled():
    profile = {"options": ["no-sslv3", "no-tlsv1", "no-tlsv1.1"]}
    legacy, method = _enabled_legacy_protocols(profile)
    assert legacy == []
    assert method == "tmoptions"


def test_legacy_protocols_explicit_fields():
    profile = {"ssl3": "disabled", "tls1": "enabled", "tls1_1": "disabled"}
    legacy, method = _enabled_legacy_protocols(profile)
    assert legacy == ["tls1"]
    assert method == "explicit_fields"


def test_legacy_protocols_unknown_when_neither_shape_present():
    legacy, method = _enabled_legacy_protocols({"name": "no-protocol-info"})
    assert legacy == []
    assert method == "unknown"


# ── Positive TLS version listing (all 5 versions, not just legacy 3) ────────────

def test_enabled_protocol_versions_reports_only_modern_versions():
    profile = {"tmOptions": "{ dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }"}
    enabled, method = _enabled_protocol_versions(profile)
    assert enabled == ["TLSv1.2", "TLSv1.3"]
    assert method == "tmoptions"


def test_enabled_protocol_versions_all_disabled_tokens_present():
    profile = {"tmOptions": "{ no-sslv3 no-tlsv1 no-tlsv1.1 no-tlsv1.2 no-tlsv1.3 }"}
    enabled, method = _enabled_protocol_versions(profile)
    assert enabled == []


def test_enabled_protocol_versions_unknown_when_undetectable():
    enabled, method = _enabled_protocol_versions({"name": "no-protocol-info"})
    assert enabled == []
    assert method == "unknown"


# ── Cipher classification ────────────────────────────────────────────────────────

def test_cipher_string_pfs_only():
    evaluation, non_pfs, hybrid = _classify_cipher_string(
        "ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_256_GCM_SHA384"
    )
    assert evaluation == "pfs_only"
    assert non_pfs == []
    assert hybrid is False


def test_cipher_string_non_pfs_only():
    evaluation, non_pfs, _ = _classify_cipher_string("AES128-SHA:AES256-SHA256")
    assert evaluation == "non_pfs_only"
    assert len(non_pfs) == 2


def test_cipher_string_mixed():
    evaluation, non_pfs, _ = _classify_cipher_string("ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA")
    assert evaluation == "mixed"
    assert non_pfs == ["AES128-SHA"]


def test_cipher_string_default_is_unknown():
    evaluation, non_pfs, hybrid = _classify_cipher_string("DEFAULT")
    assert evaluation == "unknown"
    assert non_pfs == []
    assert hybrid is False


def test_cipher_string_macro_is_unknown():
    evaluation, _, _ = _classify_cipher_string("!SSLv3:ECDHE+AES-GCM")
    assert evaluation == "unknown"


# ── Certificate classification ───────────────────────────────────────────────────

def test_cert_weak_signature():
    finding = _classify_cert("default", "/Common/old.crt", {
        "signatureAlgorithm": "sha1WithRSAEncryption", "keySize": 2048, "keyType": "rsa",
    })
    assert finding.classification == "weak"


def test_cert_classical_signature():
    finding = _classify_cert("default", "/Common/current.crt", {
        "signatureAlgorithm": "sha256WithRSAEncryption", "keySize": 2048, "keyType": "rsa",
    })
    assert finding.classification == "classical"


def test_cert_missing_metadata_is_unknown():
    finding = _classify_cert("default", "/Common/nometa.crt", {})
    assert finding.classification == "unknown"
    assert finding.key_bits is None


# ── End-to-end scoring ────────────────────────────────────────────────────────────

def test_vulnerable_profile_hits_hard_triggers_and_low_tier():
    profile = {
        "name": "legacy-vs",
        "fullPath": "/Common/legacy-vs",
        "options": ["no-tlsv1.1"],  # sslv3 and tlsv1 left enabled
        "ciphers": "AES128-SHA:AES256-SHA256",
        "certKeyChain": [{"name": "default", "cert": "/Common/weak.crt"}],
    }
    cert_index = {
        "/Common/weak.crt": {"signatureAlgorithm": "sha1WithRSAEncryption", "keySize": 1024, "keyType": "rsa"},
    }
    result = score_ssl_profile(profile, "client", cert_index, {})
    assert result.has_hard_triggers
    assert any("Deprecated" in c for c in result.circuit_breakers_triggered)
    assert result.tier == "PQC_VULNERABLE"
    assert result.score <= 39


def test_hardened_classical_profile_scores_high_without_pqc():
    profile = {
        "name": "hardened-vs",
        "fullPath": "/Common/hardened-vs",
        "options": ["no-sslv3", "no-tlsv1", "no-tlsv1.1"],
        "ciphers": "ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_256_GCM_SHA384",
        "certKeyChain": [{"name": "default", "cert": "/Common/strong.crt"}],
    }
    cert_index = {
        "/Common/strong.crt": {"signatureAlgorithm": "sha256WithRSAEncryption", "keySize": 3072, "keyType": "rsa"},
    }
    result = score_ssl_profile(profile, "client", cert_index, {})
    assert not result.has_hard_triggers
    # No PQC-hybrid group configured, so it must land in CLASSICAL_HARDENED,
    # not PQC_READY, regardless of how few classical-hygiene deductions apply.
    assert result.tier == "CLASSICAL_HARDENED"
    assert 65 <= result.score < 85


def test_pqc_hybrid_profile_reaches_top_band():
    profile = {
        "name": "pqc-vs",
        "fullPath": "/Common/pqc-vs",
        "options": ["no-sslv3", "no-tlsv1", "no-tlsv1.1"],
        "ciphers": "ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_256_GCM_SHA384:x25519_mlkem768",
        "certKeyChain": [{"name": "default", "cert": "/Common/strong.crt"}],
    }
    cert_index = {
        "/Common/strong.crt": {"signatureAlgorithm": "sha256WithRSAEncryption", "keySize": 3072, "keyType": "rsa"},
    }
    result = score_ssl_profile(profile, "client", cert_index, {})
    assert result.pqc_hybrid_detected
    assert result.tier == "PQC_READY"
    assert result.score >= 85


# ── Regression: real BIG-IP 17.5.1.5 API captures ────────────────────────────────
#
# Trimmed to the fields that matter, from live GETs against
# /mgmt/tm/ltm/profile/client-ssl/~Common~test and
# /mgmt/tm/ltm/profile/server-ssl/~Common~serverssl. These caught two real
# bugs: (1) protocol options live under `tmOptions` (a string), not
# `options` (a list) — every real profile was reporting protocol_detection
# "unknown" before the fix; (2) TMOS represents an unset cipherGroup/ciphers
# field as the literal string "none", which is truthy in Python and was
# being mistaken for an actual cipher group reference.

_REAL_CLIENT_SSL_PROFILE = {
    "name": "test",
    "partition": "Common",
    "fullPath": "/Common/test",
    "cert": "/Common/my-selfsigned-cert",
    "key": "/Common/my-selfsigned-cert",
    "cipherGroup": "/Common/PQC",
    "ciphers": "none",
    "tmOptions": "{ dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }",
    "certKeyChain": [
        {
            "name": "my-selfsigned-cert_0",
            "cert": "/Common/my-selfsigned-cert",
            "chain": "none",
            "key": "/Common/my-selfsigned-cert",
            "usage": "SERVER",
        },
    ],
}

_REAL_SERVER_SSL_PROFILE = {
    "name": "serverssl",
    "partition": "Common",
    "fullPath": "/Common/serverssl",
    "cert": "none",
    "key": "none",
    "cipherGroup": "none",
    "ciphers": "DEFAULT",
    "tmOptions": "{ dont-insert-empty-fragments }",
}


def test_real_client_ssl_profile_uses_cipher_group_not_none():
    # cipherGroup is a real reference ("/Common/PQC") and must be resolved
    # via the cipher-group index, not misread as the ciphers string.
    cipher_group_index = {
        "/Common/PQC": {"allow": [{"name": "/Common/f5-ecc"}]},
    }
    cert_index = {
        "/Common/my-selfsigned-cert": {
            "signatureAlgorithm": "sha256WithRSAEncryption", "keySize": 2048, "keyType": "rsa",
        },
    }
    result = score_ssl_profile(_REAL_CLIENT_SSL_PROFILE, "client", cert_index, cipher_group_index)
    assert result.cipher_source == "cipherGroup"
    # tmOptions has no-sslv3/no-tlsv1/no-tlsv1.1 all present -> no legacy protocols enabled.
    assert result.legacy_protocols_enabled == []
    assert result.protocol_detection == "tmoptions"
    assert result.protocols_enabled == ["TLSv1.2", "TLSv1.3"]
    # Both raw settings are reported regardless of which one is "active" —
    # cipherGroup is real, ciphers reads "none" (cipherGroup governs).
    assert result.cipher_group == "/Common/PQC"
    assert result.cipher_string == "—"


def test_real_server_ssl_profile_none_literals_do_not_look_like_real_values():
    # cipherGroup="none" and cert="none" must not be treated as configured.
    result = score_ssl_profile(_REAL_SERVER_SSL_PROFILE, "server", {}, {})
    assert result.cipher_source == "ciphers_string"
    assert result.cipher_evaluation == "unknown"  # "DEFAULT" isn't resolvable
    assert result.cert_findings == []  # cert="none" -> no cert configured, not "unknown cert"
    # Both raw settings reported: cipherGroup reads "none" (not configured),
    # ciphers is a real value ("DEFAULT").
    assert result.cipher_group == "—"
    assert result.cipher_string == "DEFAULT"
    # tmOptions has no no-* tokens at all -> every version reads as enabled.
    assert result.protocols_enabled == ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]


def test_real_client_ssl_profile_cert_lookup_with_crt_suffix_variance():
    # The profile's cert reference has no ".crt" suffix; some TMOS ssl-cert
    # objects report fullPath *with* the suffix. lookup_cert must bridge that.
    cert_index = {
        "/Common/my-selfsigned-cert.crt": {
            "signatureAlgorithm": "sha256WithRSAEncryption", "keySize": 2048, "keyType": "rsa",
        },
    }
    cert_obj = lookup_cert(cert_index, "/Common/my-selfsigned-cert")
    assert cert_obj is not None
    assert cert_obj["keySize"] == 2048
