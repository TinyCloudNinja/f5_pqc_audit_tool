from src.pqc_auditor import (
    _classify_cert,
    _classify_cipher_string,
    _enabled_legacy_protocols,
    score_ssl_profile,
)


# ── Protocol detection ───────────────────────────────────────────────────────────

def test_legacy_protocols_options_list_all_disabled():
    profile = {"options": ["no-sslv3", "no-tlsv1", "no-tlsv1.1"]}
    legacy, method = _enabled_legacy_protocols(profile)
    assert legacy == []
    assert method == "options_list"


def test_legacy_protocols_options_list_sslv3_enabled():
    profile = {"options": ["no-tlsv1", "no-tlsv1.1"]}
    legacy, method = _enabled_legacy_protocols(profile)
    assert "ssl3" in legacy
    assert method == "options_list"


def test_legacy_protocols_explicit_fields():
    profile = {"ssl3": "disabled", "tls1": "enabled", "tls1_1": "disabled"}
    legacy, method = _enabled_legacy_protocols(profile)
    assert legacy == ["tls1"]
    assert method == "explicit_fields"


def test_legacy_protocols_unknown_when_neither_shape_present():
    legacy, method = _enabled_legacy_protocols({"name": "no-protocol-info"})
    assert legacy == []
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
