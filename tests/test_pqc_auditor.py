from datetime import datetime, timedelta, timezone

from src.crypto_inventory import lookup_cert
from src.pqc_auditor import (
    _classify_cert,
    _classify_cipher_string,
    _enabled_legacy_protocols,
    _enabled_protocol_versions,
    _parse_tmos_cert_expiration,
    _parse_tmos_option_set,
    _tmos_major_version,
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


def test_cipher_string_default_is_unknown_without_known_version():
    evaluation, non_pfs, hybrid = _classify_cipher_string("DEFAULT")
    assert evaluation == "unknown"
    assert non_pfs == []
    assert hybrid is False


def test_cipher_string_macro_is_unknown():
    evaluation, _, _ = _classify_cipher_string("!SSLv3:ECDHE+AES-GCM")
    assert evaluation == "unknown"


# ── DEFAULT cipher bundle resolution (F5 KB K000134647) ─────────────────────────
#
# The DEFAULT bundle mixes forward-secret suites (ECDHE-*, DHE-RSA-*) with
# non-forward-secret ones (plain RSA-* like AES128-SHA, CAMELLIA*-SHA), so a
# profile using literal "DEFAULT" on a known TMOS version should classify
# as "mixed", not "unknown".

def test_cipher_string_default_resolves_on_tmos_17():
    evaluation, non_pfs, hybrid = _classify_cipher_string("DEFAULT", tmos_major_version=17)
    assert evaluation == "mixed"
    assert "AES128-SHA" in non_pfs
    assert "CAMELLIA128-SHA" in non_pfs
    assert hybrid is False


def test_cipher_string_default_resolves_on_tmos_21():
    evaluation, non_pfs, hybrid = _classify_cipher_string("DEFAULT", tmos_major_version=21)
    assert evaluation == "mixed"
    assert len(non_pfs) > 0


def test_cipher_string_default_unresolved_on_unconfirmed_version():
    # Only versions this tool has a confirmed cipher list for get the
    # substitution — an older/different major version must not silently
    # be assumed to share the 17.x/21.x bundle.
    evaluation, non_pfs, hybrid = _classify_cipher_string("DEFAULT", tmos_major_version=14)
    assert evaluation == "unknown"
    assert non_pfs == []


def test_cipher_string_default_ecdhe_ecdsa_suites_are_forward_secret():
    evaluation, non_pfs, _ = _classify_cipher_string("DEFAULT", tmos_major_version=17)
    non_pfs_set = set(non_pfs)
    assert "ECDHE-ECDSA-AES128-GCM-SHA256" not in non_pfs_set
    assert "DHE-RSA-AES128-GCM-SHA256" not in non_pfs_set
    assert "TLS13-AES128-GCM-SHA256" not in non_pfs_set


# ── TMOS version parsing from selfLink ───────────────────────────────────────────

def test_tmos_major_version_parses_selflink():
    profile = {"selfLink": "https://localhost/mgmt/tm/ltm/profile/client-ssl/~Common~test?ver=17.5.1.5"}
    assert _tmos_major_version(profile) == 17


def test_tmos_major_version_parses_selflink_v21():
    profile = {"selfLink": "https://localhost/mgmt/tm/ltm/profile/client-ssl/~Common~test?ver=21.0.0.1"}
    assert _tmos_major_version(profile) == 21


def test_tmos_major_version_none_when_absent():
    assert _tmos_major_version({"name": "no-selflink"}) is None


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


def test_real_server_ssl_profile_default_ciphers_resolve_with_selflink_version():
    # Same profile, but with the selfLink TMOS actually includes on every
    # real object ("?ver=17.5.1.5") — DEFAULT should now resolve to a real
    # (mixed forward-secrecy) evaluation instead of "unknown".
    profile = dict(_REAL_SERVER_SSL_PROFILE)
    profile["selfLink"] = "https://localhost/mgmt/tm/ltm/profile/server-ssl/~Common~serverssl?ver=17.5.1.5"
    result = score_ssl_profile(profile, "server", {}, {})
    assert result.tmos_major_version == 17
    assert result.cipher_evaluation == "mixed"
    assert result.cipher_default_bundle_resolved is True
    assert len(result.non_pfs_ciphers) > 0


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


# ── Regression: real /mgmt/tm/ltm/cipher/rule + cipher/group API captures ──────
#
# Trimmed from live GETs against /mgmt/tm/ltm/cipher/rule and
# /mgmt/tm/ltm/cipher/group on a 17.5.1.5 device. These caught three bugs:
# (1) a cipher group's `allow` list entries carry a bare `name` + their own
# `partition`, never a `fullPath` — the rule index (keyed by fullPath) has
# to be resolved by building the fullPath from those two fields, exactly
# like crypto_inventory.vs_profile_full_path() does for SSL-profile refs;
# (2) a rule's dh-groups can legitimately spell the classic group side as
# the literal token "DEFAULT" (e.g. "X25519MLKEM768:DEFAULT") rather than
# a named curve, which must still count as "classic" for DH-order-bug
# detection; (3) stock cipher rules use TMOS category/macro keywords
# ("ECDHE", "AES-GCM", "CC_STIP", "fips") in `cipher`, not literal suite
# names, and must classify as "unknown" rather than misreading a bare
# "ECDHE" token as a non-PFS suite.

_REAL_PQC_RULE_BUGGY_ORDER = {
    "name": "PQC", "partition": "Common", "fullPath": "/Common/PQC",
    "cipher": "DEFAULT", "dhGroups": "X25519MLKEM768:DEFAULT", "signatureAlgorithms": "DEFAULT",
}
_REAL_PQC_RULE_CORRECT_ORDER = {
    "name": "PQC_CipherRule", "partition": "Common", "fullPath": "/Common/PQC_CipherRule",
    "cipher": "DEFAULT", "dhGroups": "X25519:X25519MLKEM768", "signatureAlgorithms": "DEFAULT",
}
_REAL_STOCK_RULES = {
    "/Common/f5-aes": {
        "name": "f5-aes", "partition": "Common", "fullPath": "/Common/f5-aes",
        "cipher": "AES-GCM:AES", "dhGroups": "DEFAULT", "signatureAlgorithms": "DEFAULT",
    },
    "/Common/f5-cc-stip": {
        "name": "f5-cc-stip", "partition": "Common", "fullPath": "/Common/f5-cc-stip",
        "cipher": "CC_STIP", "dhGroups": "P256:P384:FFDHE2048:FFDHE3072:FFDHE4096",
        "signatureAlgorithms": "DEFAULT",
    },
    "/Common/f5-ecc": {
        "name": "f5-ecc", "partition": "Common", "fullPath": "/Common/f5-ecc",
        "cipher": "ECDHE:ECDHE_ECDSA", "dhGroups": "DEFAULT", "signatureAlgorithms": "DEFAULT",
    },
    "/Common/f5-fips": {
        "name": "f5-fips", "partition": "Common", "fullPath": "/Common/f5-fips",
        "cipher": "fips", "dhGroups": "P256:P384:FFDHE2048:FFDHE3072:FFDHE4096",
        "signatureAlgorithms": "DEFAULT",
    },
}

_REAL_CIPHER_RULE_INDEX = {
    "/Common/PQC": _REAL_PQC_RULE_BUGGY_ORDER,
    "/Common/PQC_CipherRule": _REAL_PQC_RULE_CORRECT_ORDER,
    **_REAL_STOCK_RULES,
}

# Real /mgmt/tm/ltm/cipher/group `allow` list shape: bare `name` + own
# `partition`, no `fullPath` on the entry itself.
_REAL_PQC_CIPHER_GROUP = {
    "name": "PQC", "partition": "Common", "fullPath": "/Common/PQC",
    "allow": [{"name": "PQC", "partition": "Common"}],
}
_REAL_PQC_CIPHERGROUP_CIPHER_GROUP = {
    "name": "PQC_CipherGroup", "partition": "Common", "fullPath": "/Common/PQC_CipherGroup",
    "allow": [{"name": "PQC_CipherRule", "partition": "Common"}],
}
_REAL_F5_ECC_CIPHER_GROUP = {
    "name": "f5-ecc", "partition": "Common", "fullPath": "/Common/f5-ecc",
    "allow": [{"name": "f5-ecc", "partition": "Common"}],
}


def test_classify_cipher_group_resolves_bare_name_plus_partition_allow_entry():
    # This is the core resolution bug: allow-list entries have no fullPath,
    # only name+partition, so a naive index lookup on bare `name` would
    # never match a fullPath-keyed rule_index.
    from src.pqc_auditor import _classify_cipher_group

    result = _classify_cipher_group(_REAL_PQC_CIPHERGROUP_CIPHER_GROUP, _REAL_CIPHER_RULE_INDEX, (17, 5, 1))
    assert result.dh_groups == ["X25519", "X25519MLKEM768"]
    assert result.pqc_hybrid_detected is True


def test_dh_group_order_bug_detected_on_real_buggy_pqc_rule():
    from src.pqc_auditor import _classify_cipher_group

    result = _classify_cipher_group(_REAL_PQC_CIPHER_GROUP, _REAL_CIPHER_RULE_INDEX, (17, 5, 1))
    assert result.dh_groups == ["X25519MLKEM768", "DEFAULT"]
    assert result.pqc_hybrid_detected is True
    assert result.dh_group_order_issue is True


def test_dh_group_order_bug_not_flagged_on_real_correct_order_rule():
    from src.pqc_auditor import _classify_cipher_group

    result = _classify_cipher_group(_REAL_PQC_CIPHERGROUP_CIPHER_GROUP, _REAL_CIPHER_RULE_INDEX, (17, 5, 1))
    assert result.dh_group_order_issue is False


def test_dh_group_order_bug_suppressed_on_tmos_21():
    from src.pqc_auditor import _classify_cipher_group

    result = _classify_cipher_group(_REAL_PQC_CIPHER_GROUP, _REAL_CIPHER_RULE_INDEX, (21, 0, 0))
    assert result.dh_group_order_issue is False


def test_stock_category_keyword_rules_classify_as_unknown_not_non_pfs():
    # f5-ecc's cipher is "ECDHE:ECDHE_ECDSA" — category keywords, not suite
    # names. Before the fix this was misread as two non-PFS literal suites.
    from src.pqc_auditor import _classify_cipher_group

    result = _classify_cipher_group(_REAL_F5_ECC_CIPHER_GROUP, _REAL_CIPHER_RULE_INDEX, (17, 5, 1))
    assert result.evaluation == "unknown"
    assert result.non_pfs == []


def test_cipher_string_category_keywords_cc_stip_and_fips_are_unknown():
    assert _classify_cipher_string("CC_STIP")[0] == "unknown"
    assert _classify_cipher_string("fips")[0] == "unknown"
    assert _classify_cipher_string("AES-GCM:AES")[0] == "unknown"


def test_end_to_end_client_profile_with_real_pqc_cipher_group_and_rule_index():
    # Full score_ssl_profile path: cipherGroup -> cipher_group_index ->
    # cipher_rule_index, using the real PQC_CipherGroup/PQC_CipherRule pair
    # (correct dh-groups ordering) with TLS 1.3 enabled.
    profile = {
        "name": "pqc-client", "partition": "Common", "fullPath": "/Common/pqc-client",
        "cipherGroup": "/Common/PQC_CipherGroup", "ciphers": "none",
        "tmOptions": "{ no-sslv3 no-tlsv1 no-tlsv1.1 }",
    }
    cipher_group_index = {"/Common/PQC_CipherGroup": _REAL_PQC_CIPHERGROUP_CIPHER_GROUP}
    result = score_ssl_profile(
        profile, "client", {}, cipher_group_index,
        cipher_rule_index=_REAL_CIPHER_RULE_INDEX,
    )
    assert result.pqc_hybrid_detected is True
    assert result.pqc_hybrid_active is True
    assert result.pqc_dh_group_order_issue is False


def test_end_to_end_client_profile_with_real_buggy_pqc_group_flags_order_bug():
    profile = {
        "name": "pqc-client-buggy", "partition": "Common", "fullPath": "/Common/pqc-client-buggy",
        "cipherGroup": "/Common/PQC", "ciphers": "none",
        "tmOptions": "{ }",  # TLS 1.2 still enabled -> order bug is live
    }
    cipher_group_index = {"/Common/PQC": _REAL_PQC_CIPHER_GROUP}
    result = score_ssl_profile(
        profile, "client", {}, cipher_group_index,
        cipher_rule_index=_REAL_CIPHER_RULE_INDEX,
    )
    assert result.pqc_dh_group_order_issue is True
    assert result.has_hard_triggers is True
    assert any("K000161411" in label for label in result.circuit_breakers_triggered)


# ── Regression: real sys/crypto/cert + sys/crypto/key API captures ──────────────
#
# These are separate endpoints entirely from what earlier tests assumed
# (sys/file/ssl-cert). Trimmed versions of live GETs against
# /mgmt/tm/sys/crypto/cert/~Common~my-selfsigned-cert and
# /mgmt/tm/sys/crypto/key/~Common~my-selfsigned-cert. Notably: no
# signatureAlgorithm field exists on the cert object, and there is no
# notBefore field anywhere — only `expiration` (notAfter) — so remaining
# validity is computable but original issued-for duration is not.

_REAL_CERT_OBJECT = {
    "kind": "tm:sys:crypto:cert:certstate",
    "name": "/Common/my-selfsigned-cert",
    "fullPath": "/Common/my-selfsigned-cert",
    "apiRawValues": {
        "certificateKeySize": "2048",
        "expiration": "Jul  3 15:14:03 2027 GMT",
        "issuer": "emailAddress=b.vinson@f5.com,CN=ltm.siteb.f5demo.com",
        "publicKeyType": "RSA",
    },
    "commonName": "ltm.siteb.f5demo.com",
    "country": "US",
    "emailAddress": "b.vinson@f5.com",
    "fingerprint": "SHA256/7B:64:1B:63:9B:59:08:3...",
    "organization": "F5 Government Solutions llc",
    "ou": "Lab",
    "state": "VA",
    "subjectAlternativeName": "DNS:www.f5demo.com",
}

_REAL_KEY_OBJECT = {
    "kind": "tm:sys:crypto:key:keystate",
    "name": "/Common/my-selfsigned-cert",
    "fullPath": "/Common/my-selfsigned-cert",
    "keySize": "2048",
    "keyType": "rsa-private",
    "securityType": "normal",
}


def test_real_cert_and_key_objects_report_correct_key_size_and_subject():
    finding = _classify_cert("default", "/Common/my-selfsigned-cert", _REAL_CERT_OBJECT, _REAL_KEY_OBJECT)

    assert finding.key_bits == 2048
    assert finding.key_type == "rsa"
    # No signature algorithm field exists on this endpoint -> honest
    # "unknown", not fabricated from the issuer string or guessed.
    assert finding.signature_algorithm == "unknown"
    assert finding.classification == "unknown"
    assert finding.subject == (
        "CN=ltm.siteb.f5demo.com, O=F5 Government Solutions llc, OU=Lab, "
        "ST=VA, C=US, emailAddress=b.vinson@f5.com"
    )
    assert finding.san == "DNS:www.f5demo.com"


def test_real_cert_object_key_size_prefers_dedicated_key_object():
    # The cert's own apiRawValues copy would be wrong here if used instead
    # of the dedicated key object — the key object is more authoritative
    # since certKeyChain cert/key references can point at different names.
    cert_obj = dict(_REAL_CERT_OBJECT)
    cert_obj["apiRawValues"] = dict(cert_obj["apiRawValues"], certificateKeySize="9999")
    finding = _classify_cert("default", "/Common/x", cert_obj, _REAL_KEY_OBJECT)
    assert finding.key_bits == 2048


def test_real_cert_object_falls_back_to_apiRawValues_when_no_key_object():
    finding = _classify_cert("default", "/Common/x", _REAL_CERT_OBJECT, key_obj=None)
    assert finding.key_bits == 2048
    assert finding.key_type == "rsa"


# ── Certificate expiration parsing ───────────────────────────────────────────────

def test_parse_tmos_cert_expiration_double_space_single_digit_day():
    dt = _parse_tmos_cert_expiration("Jul  3 15:14:03 2027 GMT")
    assert dt == datetime(2027, 7, 3, 15, 14, 3, tzinfo=timezone.utc)


def test_parse_tmos_cert_expiration_single_space_single_digit_day():
    dt = _parse_tmos_cert_expiration("Jul 3 15:14:03 2027 GMT")
    assert dt == datetime(2027, 7, 3, 15, 14, 3, tzinfo=timezone.utc)


def test_parse_tmos_cert_expiration_two_digit_day():
    dt = _parse_tmos_cert_expiration("Dec 25 08:00:00 2030 GMT")
    assert dt == datetime(2030, 12, 25, 8, 0, 0, tzinfo=timezone.utc)


def test_parse_tmos_cert_expiration_unparseable_returns_none():
    assert _parse_tmos_cert_expiration("garbage") is None
    assert _parse_tmos_cert_expiration(None) is None
    assert _parse_tmos_cert_expiration("") is None


def test_real_cert_expiration_date_and_days_remaining_are_computed():
    finding = _classify_cert("default", "/Common/my-selfsigned-cert", _REAL_CERT_OBJECT, _REAL_KEY_OBJECT)
    assert finding.expiration_date == "2027-07-03"
    expected_exp = _parse_tmos_cert_expiration(_REAL_CERT_OBJECT["apiRawValues"]["expiration"])
    expected_days = (expected_exp - datetime.now(timezone.utc)).days
    assert finding.days_until_expiration == expected_days
    assert finding.expiry_status == "ok"  # far in the future relative to any plausible test run date


# ── Expiration-based scoring ──────────────────────────────────────────────────────

def _cert_with_expiration(days_from_now: int) -> dict:
    exp_dt = datetime.now(timezone.utc) + timedelta(days=days_from_now)
    return {
        "apiRawValues": {
            "certificateKeySize": "3072",
            "expiration": exp_dt.strftime("%b %d %H:%M:%S %Y GMT"),
            "publicKeyType": "RSA",
        },
        "commonName": "test.example.com",
    }


def _hardened_profile(name: str, cert_ref: str) -> dict:
    return {
        "name": name,
        "fullPath": f"/Common/{name}",
        "tmOptions": "{ dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }",
        "ciphers": "ECDHE-RSA-AES128-GCM-SHA256",
        "certKeyChain": [{"name": "default", "cert": cert_ref}],
    }


def test_expired_cert_is_hard_trigger_and_forces_vulnerable_tier():
    profile = _hardened_profile("expired-vs", "/Common/expired.crt")
    cert_index = {"/Common/expired.crt": _cert_with_expiration(-10)}
    result = score_ssl_profile(profile, "client", cert_index, {})
    assert result.has_hard_triggers
    assert any("expired" in c.lower() for c in result.circuit_breakers_triggered)
    assert result.tier == "PQC_VULNERABLE"


def test_expiring_soon_cert_deducts_but_is_not_hard_trigger():
    profile = _hardened_profile("soon-vs", "/Common/soon.crt")
    cert_index = {"/Common/soon.crt": _cert_with_expiration(10)}
    result = score_ssl_profile(profile, "client", cert_index, {})
    assert not result.has_hard_triggers
    assert any(f["category"] == "cert_expiring_soon" for f in result.contributing_factors)


def test_long_remaining_validity_is_low_weight_informational_not_hard_trigger():
    profile = _hardened_profile("long-vs", "/Common/long.crt")
    cert_index = {"/Common/long.crt": _cert_with_expiration(800)}  # well over 398 days
    result = score_ssl_profile(profile, "client", cert_index, {})
    assert not result.has_hard_triggers
    assert any(f["category"] == "cert_long_remaining_validity" for f in result.contributing_factors)


def test_comfortable_remaining_validity_has_no_expiration_findings():
    profile = _hardened_profile("ok-vs", "/Common/ok.crt")
    cert_index = {"/Common/ok.crt": _cert_with_expiration(200)}  # neither soon nor long
    result = score_ssl_profile(profile, "client", cert_index, {})
    categories = {f["category"] for f in result.contributing_factors}
    assert "cert_expiring_soon" not in categories
    assert "cert_long_remaining_validity" not in categories
