"""
Post-Quantum Cryptography (PQC) readiness scoring configuration for TLS
profiles on F5 BIG-IP.

All classification tables, weights, and band thresholds live here so the
audit criteria can be tuned without touching scorer logic.

Threat model this tool scores against:
  1. "Harvest now, decrypt later" — traffic encrypted today with a
     classical (non-PFS or RSA-key-exchange) cipher can be recorded and
     decrypted retroactively once a cryptographically relevant quantum
     computer exists. Forward-secret key exchange (ECDHE/DHE) narrows
     that window; PQC/hybrid key exchange closes it.
  2. Long-lived authentication — certificate signature algorithms and key
     sizes matter because a forged signature undermines trust for as long
     as the cert (and any cert chained from the same CA key) is valid.
  3. Today's classical hygiene — most of what an audit finds *right now*
     will be classical misconfiguration (legacy protocols, non-PFS
     ciphers, weak keys), not PQC-hybrid adoption, since PQC/hybrid TLS
     key exchange support is still rolling out. The scoring model weights
     classical hygiene heavily and treats PQC-hybrid adoption as a
     forward-looking, lower-weight signal today — but the config is
     structured so that weighting can shift as PQC adoption matures.

References: NIST SP 1800-38 (Migration to PQC), NIST FIPS 203/204/205
(ML-KEM / ML-DSA / SLH-DSA), NSA CNSA 2.0 timeline.
"""
from __future__ import annotations

from typing import Dict

# ── Legacy / deprecated TLS protocol versions ───────────────────────────────────
# Presence of any of these enabled on a profile is a hard trigger regardless of
# cipher/key strength — they predate modern AEAD ciphers and PFS-only
# enforcement, and several have known practical breaks (POODLE, BEAST).
LEGACY_PROTOCOLS: frozenset = frozenset({"ssl3", "sslv3", "tls1", "tlsv1", "tls1_1", "tlsv1_1"})

# TMOS client-ssl/server-ssl profiles express enabled protocols in one of a
# few shapes depending on version:
#   (a) `tmOptions` — confirmed against a live BIG-IP 17.5.1.5 GET response
#       to be a tmsh-style curly-brace *string*, e.g.
#       "{ dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }" —
#       not a JSON array. Protocol is DISABLED if its no-* token is present.
#   (b) `options` — a plain JSON array of the same no-* tokens, reported
#       for some other TMOS versions/endpoints.
#   (c) explicit per-version fields (`ssl3`, `tls1`, `tls1_1`, `tls1_2`,
#       `tls1_3`) each set to "enabled"/"disabled".
# The scorer reads all shapes defensively — see
# pqc_auditor._enabled_legacy_protocols / _parse_tmos_option_set.
OPTIONS_DISABLE_TOKENS: Dict = {
    "ssl3": "no-sslv3",
    "tls1": "no-tlsv1",
    "tls1_1": "no-tlsv1.1",
}

# Full protocol version -> (disable token, human label) map, covering all
# five versions rather than just the legacy three above. Used for the
# executive-facing "enabled TLS/SSL versions" report (a positive listing —
# e.g. "TLSv1.2, TLSv1.3" — not just a legacy/not-legacy flag).
ALL_PROTOCOL_TOKENS: Dict = {
    "ssl3":   ("no-sslv3",   "SSLv3"),
    "tls1":   ("no-tlsv1",   "TLSv1.0"),
    "tls1_1": ("no-tlsv1.1", "TLSv1.1"),
    "tls1_2": ("no-tlsv1.2", "TLSv1.2"),
    "tls1_3": ("no-tlsv1.3", "TLSv1.3"),
}

# ── Cipher key-exchange classification ──────────────────────────────────────────
# OpenSSL-style cipher suite name prefixes. A suite is forward-secret if it
# negotiates an ephemeral key (ECDHE/DHE); static RSA key exchange
# ("RSA-AES..." with no ECDHE/DHE prefix, or classic names like
# "AES128-SHA") has no forward secrecy — the single long-term RSA key
# decrypts every past session once broken, making it the highest-priority
# harvest-now-decrypt-later exposure.
#
# "TLS13-" is F5's own naming for TLS 1.3 suites (e.g.
# "TLS13-AES128-GCM-SHA256" — confirmed via F5 KB K000134647), distinct
# from the OpenSSL-style "TLS_AES_"/"TLS_CHACHA20_" names; both are
# recognized since either could appear depending on context.
FORWARD_SECRET_PREFIXES: tuple = ("ECDHE-", "DHE-", "TLS_AES_", "TLS_CHACHA20_", "TLS13-")

# TLS 1.3 cipher suite names (RFC 8446) are already PFS-only by construction
# (key exchange is negotiated separately via supported_groups); they're
# included in FORWARD_SECRET_PREFIXES above.

# ── DEFAULT cipher bundle resolution ─────────────────────────────────────────────
#
# `ciphers: "DEFAULT"` is a macro whose expansion is version-dependent and
# can't be evaluated generically — but the concrete suite list for a known
# version can be looked up instead of giving up with "unknown". Per F5 KB
# K000134647 ("SSL ciphers used in the default SSL profiles (17.x)",
# published 2023-05-17, updated 2024-01-24), these are the suites in the
# default Client/Server SSL profile's DEFAULT cipher list on TMOS 17.x
# (base list plus the CCM/CCM8 suites added beginning in 17.1.1). The same
# bundle is treated as applicable to 21.x per direct confirmation — no
# separate published K-article for 21.x existed when this was added.
#
# Note: the TLS13-* suites below are present in tmm's DEFAULT list but are
# NOT negotiable unless TLS 1.3 is separately enabled — by default it's
# disabled via the "No TLSv1.3" tmOptions token. Cipher-suite resolution
# here and protocol-version enablement (pqc_auditor._enabled_protocol_versions)
# are evaluated independently and combined only in the human-readable report.
DEFAULT_CIPHER_BUNDLE: tuple = (
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-CBC-SHA",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-CBC-SHA",
    "ECDHE-RSA-AES256-SHA384",
    "AES128-GCM-SHA256",
    "AES128-SHA",
    "AES128-SHA256",
    "AES256-GCM-SHA384",
    "AES256-SHA",
    "AES256-SHA256",
    "CAMELLIA128-SHA",
    "CAMELLIA256-SHA",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-ECDSA-AES256-SHA384",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES128-SHA",
    "DHE-RSA-AES128-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-AES256-SHA",
    "DHE-RSA-AES256-SHA256",
    "DHE-RSA-CAMELLIA128-SHA",
    "DHE-RSA-CAMELLIA256-SHA",
    "TLS13-AES128-GCM-SHA256",
    "TLS13-AES256-GCM-SHA384",
    # Added beginning in BIG-IP 17.1.1
    "ECDHE-ECDSA-AES128-CCM",
    "ECDHE-ECDSA-AES256-CCM",
    "ECDHE-ECDSA-AES128-CCM8",
    "ECDHE-ECDSA-AES256-CCM8",
)

# Major TMOS versions this bundle is confirmed/treated as applicable to.
# Gates the substitution so it isn't silently misapplied to a device
# running a version with a genuinely different DEFAULT list (F5 publishes
# separate K-articles per major version — 14.x/15.x/16.x differ).
DEFAULT_CIPHER_BUNDLE_VERSIONS: frozenset = frozenset({17, 21})

# ── PQC hybrid key exchange (F5 KB K000161408 | K000149577 | K000157923) ────────
#
# Confirmed: PQC key exchange on BIG-IP is configured *exclusively* through
# a Cipher Rule's `dh-groups` field, referenced by a Cipher Group, in turn
# referenced by a profile's `cipherGroup` — never via a traditional
# OpenSSL-style cipher string. It also requires TLS 1.3 (PQC is not
# compatible with any earlier protocol version). See pqc_auditor for how
# `dh-groups` is resolved and combined with protocol-version enablement.
#
# Minimum BIG-IP version per group:
#   X25519KYBER768   17.5.0+   being deprecated — transition to MLKEM768
#   X25519MLKEM768   17.5.1+   recommended — NIST-approved (FIPS 203 / ML-KEM)
# BIG-IP 16.x and earlier do not support PQC at all.
PQC_HYBRID_GROUPS_RECOMMENDED: frozenset = frozenset({
    "x25519mlkem768",       # confirmed exact TMOS name
    "x25519_mlkem768",      # underscore variant, kept defensively
    "secp256r1_mlkem768",
    "secp256r1mlkem768",
    "secp384r1_mlkem1024",
})
PQC_HYBRID_GROUPS_DEPRECATED: frozenset = frozenset({
    "x25519kyber768",       # confirmed exact TMOS name
    "x25519_kyber768",      # pre-standardization draft name / underscore variant
    "p256_kyber768",
})
PQC_HYBRID_GROUPS: frozenset = PQC_HYBRID_GROUPS_RECOMMENDED | PQC_HYBRID_GROUPS_DEPRECATED

# Classic (non-PQC) DH/ECDHE group names that can appear alongside a hybrid
# group in a cipher rule's `dh-groups` list. Used to detect the DH-group
# ordering bug below (K000161411 / Bug ID 2064505).
#
# "default" is included because a real TMOS dh-groups string can be
# "X25519MLKEM768:DEFAULT" — the literal token DEFAULT stands in for the
# classic group set here and must be recognized as classic-equivalent for
# order-bug detection to work (confirmed via live /Common/PQC cipher rule).
CLASSIC_DH_GROUP_NAMES: frozenset = frozenset({
    "x25519", "secp256r1", "secp384r1", "secp521r1",
    "p-256", "p-384", "p-521",
    "p256", "p384", "p521",  # confirmed exact TMOS names (no hyphen)
    "ffdhe2048", "ffdhe3072", "ffdhe4096",
    "default",
})

# TMOS cipher-rule `cipher` field macro/category keywords (as opposed to
# literal OpenSSL suite names like "ECDHE-RSA-AES256-GCM-SHA384"). Confirmed
# via live stock cipher rules (f5-aes, f5-ecc, f5-cc-stip, f5-fips,
# f5-secure, f5-hw_keys): a stock rule's `cipher` value is often built from
# these category tokens joined with ':', not from individual suite names.
# When present, per-suite forward-secrecy classification (which inspects
# suite-name prefixes like "ECDHE-") cannot reliably apply, so callers
# should treat the string as "unknown" rather than misreading a bare
# category token (e.g. "ECDHE") as a non-PFS literal suite.
CIPHER_CATEGORY_KEYWORDS: frozenset = frozenset({
    "ecdhe", "ecdhe_ecdsa", "ecdhe_rsa", "rsa", "dhe", "dhe_rsa", "dhe_dss",
    "aes", "aes-gcm", "aes-ccm", "3des", "rc4", "des", "md5", "sha",
    "exp", "null", "adh", "cc_stip", "fips", "ecdsa", "dss", "suiteb",
    "gcm", "cbc", "native", "compat",
})

# Per K000161411 (Bug ID 2064505): on BIG-IP versions prior to 21.x,
# placing the hybrid KEM group *before* the classic DH group in a cipher
# rule's dh-groups list (e.g. "X25519MLKEM768:X25519") causes TLS 1.2
# handshake failures (illegal_parameter alert) for clients that negotiate
# down to TLS 1.2. The classic group must come first
# (e.g. "X25519:X25519MLKEM768"). Fixed in 21.x.
PQC_DH_GROUP_ORDER_BUG_FIXED_MAJOR_VERSION: int = 21

# ── Certificate signature algorithm classification ──────────────────────────────
WEAK_SIGNATURE_ALGOS: frozenset = frozenset({
    "md5withrsaencryption", "md5", "md5rsa",
    "sha1withrsaencryption", "sha1", "sha1rsa", "ecdsa-with-sha1",
})
CLASSICAL_SIGNATURE_ALGOS: frozenset = frozenset({
    "sha256withrsaencryption", "sha384withrsaencryption", "sha512withrsaencryption",
    "ecdsa-with-sha256", "ecdsa-with-sha384", "ecdsa-with-sha512",
    "rsassapss",
})
# ML-DSA (FIPS 204, formerly Dilithium) / SLH-DSA (FIPS 205, formerly
# SPHINCS+) — not yet deployed in mainstream BIG-IP fleets as of this
# tool's initial version, included so the classifier recognizes them the
# moment a device reports one instead of falling through to "unknown".
PQC_SIGNATURE_ALGOS: frozenset = frozenset({
    "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    "slh-dsa-sha2-128s", "slh-dsa-shake-128s", "dilithium2", "dilithium3", "sphincsplus",
})

# ── Key size thresholds ──────────────────────────────────────────────────────────
MIN_RSA_KEY_BITS: int = 2048     # below this: hard trigger (broken by classical brute force)
RECOMMENDED_RSA_KEY_BITS: int = 3072  # CNSA 2.0 baseline for RSA through the transition period
MIN_EC_KEY_BITS: int = 256

# ── Certificate validity / expiration thresholds ─────────────────────────────────
#
# Note: `sys/crypto/cert` exposes `expiration` (notAfter) but not notBefore —
# confirmed against a live BIG-IP 17.5.1.5 GET response. The tool can
# therefore report *remaining* validity precisely, but cannot compute the
# certificate's original issued-for duration (notAfter - notBefore) from
# this endpoint alone.
EXPIRING_SOON_DAYS: int = 30

# Current CA/Browser Forum maximum validity period for publicly-trusted TLS
# certificates (~13 months). A certificate with more days remaining than
# this was issued under — or is still within — a long-validity regime.
# Long-lived certificates are a forward-looking crypto-agility concern for
# the PQC transition: fleets anticipate CA guidance moving toward much
# shorter lifetimes (whispered targets range from 90 days down to hours),
# and a fleet still issuing long-lived certs today will have more/harder
# rotations to do whenever that shift lands.
LONG_VALIDITY_REMAINING_DAYS: int = 398

# ── Status ladder ────────────────────────────────────────────────────────────────
# Four bands, most-urgent first. Thresholds are inclusive, 0-100 Posture Score.
PQC_SCORING_CONFIG: dict = {
    "bands": [
        {
            "name": "PQC_VULNERABLE",
            "label": "Vulnerable — Review Now",
            "min": 0, "max": 39,
            "color": "#dc3545", "emoji": "🔴",
        },
        {
            "name": "CLASSICAL_WEAK",
            "label": "Classical Hygiene Gaps — Review Soon",
            "min": 40, "max": 64,
            "color": "#fd7e14", "emoji": "🟠",
        },
        {
            "name": "CLASSICAL_HARDENED",
            "label": "Classically Hardened — No PQC Yet",
            "min": 65, "max": 84,
            "color": "#ffc107", "emoji": "🟡",
        },
        {
            "name": "PQC_READY",
            "label": "PQC-Hybrid Ready",
            "min": 85, "max": 100,
            "color": "#28a745", "emoji": "🟢",
        },
    ],

    # Maximum Posture Score when any hard trigger fires.
    "hard_trigger_cap": 39,

    "hard_triggers": {
        "LEGACY_PROTOCOL_ENABLED": {
            "label": "Deprecated TLS/SSL protocol version enabled",
            "description": (
                "SSLv3, TLS 1.0, or TLS 1.1 is enabled on this profile. These "
                "predate AEAD ciphers and PFS-only enforcement and have known "
                "practical attacks (e.g. POODLE, BEAST)."
            ),
            "remediation": (
                "Disable SSLv3/TLS1.0/TLS1.1 on the profile, leaving only "
                "TLS 1.2 and TLS 1.3 enabled."
            ),
        },
        "WEAK_RSA_KEY_SIZE": {
            "label": "RSA key smaller than 2048 bits",
            "description": (
                "An RSA key below 2048 bits is within reach of classical "
                "factoring resources today, independent of any quantum risk."
            ),
            "remediation": "Reissue the certificate with a 3072-bit (or larger) RSA key, or migrate to ECDSA P-384.",
        },
        "WEAK_SIGNATURE_ALGORITHM": {
            "label": "Certificate signed with MD5 or SHA-1",
            "description": (
                "MD5 and SHA-1 signature algorithms have known collision "
                "attacks; browsers and clients increasingly reject them."
            ),
            "remediation": "Reissue the certificate with a SHA-256 (or stronger) signature.",
        },
        "CERT_EXPIRED": {
            "label": "Certificate has already expired",
            "description": (
                "This certificate's expiration date has passed. Clients that "
                "enforce expiration (essentially all of them) will reject the "
                "handshake."
            ),
            "remediation": "Reissue and deploy a replacement certificate immediately.",
        },
        "PQC_DH_GROUP_ORDER_BUG": {
            "label": "PQC hybrid DH group ordered before the classic group (K000161411 / Bug ID 2064505)",
            "description": (
                "The cipher rule's dh-groups list places the hybrid KEM group "
                "(e.g. X25519MLKEM768) before the classic group (e.g. X25519). "
                "On BIG-IP versions prior to 21.x this causes TLS 1.2 handshake "
                "failures (illegal_parameter alert) for any client that "
                "negotiates down to TLS 1.2, and this profile still has "
                "TLS 1.2 enabled."
            ),
            "remediation": (
                "Reorder the cipher rule's dh-groups so the classic group comes "
                "first, e.g. \"X25519:X25519MLKEM768\" — not "
                "\"X25519MLKEM768:X25519\"."
            ),
        },
    },

    "categories": {
        "no_forward_secrecy": {
            "label": "Non-PFS (static RSA key exchange) ciphers permitted",
            "description": (
                "The cipher configuration allows suites without ephemeral "
                "key exchange (e.g. AES128-SHA). Traffic negotiated with "
                "these suites can be decrypted retroactively if the server's "
                "long-term RSA key is ever compromised — the primary "
                "'harvest now, decrypt later' exposure."
            ),
            "remediation": (
                "Restrict the cipher string/group to ECDHE- and TLS 1.3 "
                "suites only; remove static-RSA suites entirely."
            ),
            "flat": 25,
            "max_deduction": 25,
        },
        "classical_signature_only": {
            "label": "Certificate uses a strong classical (non-PQC) signature algorithm",
            "description": (
                "SHA-256/384/512 with RSA or ECDSA is current best practice "
                "but is not quantum-resistant; a sufficiently capable "
                "quantum computer could eventually forge signatures under "
                "this key. Informational for long-lived trust anchors."
            ),
            "remediation": (
                "No action required today. Track NIST/CNSA 2.0 migration "
                "timelines for when to begin issuing ML-DSA certificates "
                "for long-lived trust anchors."
            ),
            "flat": 4,
            "max_deduction": 4,
        },
        "rsa_key_below_recommended": {
            "label": "RSA key below the 3072-bit CNSA 2.0 baseline",
            "description": (
                "The key is >= 2048 bits (not a hard failure) but below the "
                "3072-bit baseline recommended for the CNSA 2.0 transition "
                "period to extend the classical-security margin."
            ),
            "remediation": "Reissue with a 3072-bit RSA key or migrate to ECDSA P-384 at next renewal.",
            "flat": 8,
            "max_deduction": 8,
        },
        "no_pqc_hybrid_support": {
            "label": "No PQC-hybrid key exchange configured",
            "description": (
                "The profile's cipher group does not reference a cipher rule "
                "with a hybrid post-quantum key exchange group (e.g. "
                "X25519MLKEM768) in its dh-groups. This is expected for most "
                "fleets today — treated as a low-weight, forward-looking "
                "signal rather than a failure."
            ),
            "remediation": (
                "On BIG-IP 17.5.1+, configure a Cipher Rule with "
                "dh-groups X25519:X25519MLKEM768, reference it from a Cipher "
                "Group, and assign that Cipher Group to the profile (Cipher "
                "String must be \"none\"). TLS 1.3 must also be enabled — PQC "
                "is not compatible with earlier protocol versions."
            ),
            "flat": 6,
            "max_deduction": 6,
        },
        "pqc_hybrid_inactive_tls13_disabled": {
            "label": "PQC hybrid key exchange configured but TLS 1.3 is disabled",
            "description": (
                "A PQC-hybrid group is present in the cipher rule's dh-groups, "
                "but PQC is only compatible with TLS 1.3 — with TLS 1.3 "
                "disabled on this profile, the hybrid key exchange can never "
                "actually be negotiated. This is a broken/incomplete PQC "
                "rollout, not simply \"not started yet\"."
            ),
            "remediation": (
                "Enable TLS 1.3 on this profile (remove the \"No TLSv1.3\" "
                "option) so the configured PQC-hybrid group is actually usable."
            ),
            "flat": 12,
            "max_deduction": 12,
        },
        "pqc_hybrid_deprecated_group": {
            "label": "PQC hybrid active but using the deprecated X25519KYBER768 group",
            "description": (
                "PQC hybrid key exchange is active, but only the pre-standard "
                "X25519KYBER768 group is configured — F5 guidance recommends "
                "transitioning to X25519MLKEM768 (NIST-approved, FIPS 203 / "
                "ML-KEM, BIG-IP 17.5.1+)."
            ),
            "remediation": (
                "Add X25519MLKEM768 to the cipher rule's dh-groups (classic "
                "group first, e.g. \"X25519:X25519MLKEM768:X25519KYBER768\" "
                "to support both during the transition)."
            ),
            "flat": 3,
            "max_deduction": 3,
        },
        "cert_metadata_unknown": {
            "label": "Certificate signature algorithm not reported by the API",
            "description": (
                "sys/crypto/cert does not expose a signatureAlgorithm field "
                "on a confirmed live 17.5.1.5 device — this is expected, not "
                "a bug, on that version, and is the normal case for this "
                "finding. Key size is sourced from the separate sys/crypto/key "
                "object and is almost always available even when signature "
                "algorithm isn't; it's only also missing here if that key "
                "object itself couldn't be resolved."
            ),
            "remediation": (
                "Verify this certificate's key size and signature algorithm "
                "manually (e.g. `tmsh list sys crypto key` / `openssl x509 "
                "-text`) since the automated check could not confirm them."
            ),
            "flat": 3,
            "max_deduction": 3,
        },
        "cert_expiring_soon": {
            "label": f"Certificate expires within {EXPIRING_SOON_DAYS} days",
            "description": (
                "This certificate's remaining validity window is short "
                "enough to require near-term action to avoid an outage."
            ),
            "remediation": "Renew and redeploy the certificate before it expires.",
            "flat": 15,
            "max_deduction": 15,
        },
        "cert_long_remaining_validity": {
            "label": f"Certificate has more than {LONG_VALIDITY_REMAINING_DAYS} days of validity remaining",
            "description": (
                "Long-lived certificates are a forward-looking crypto-agility "
                "signal for the PQC transition, not a current security failure: "
                "CA guidance is expected to keep shortening maximum validity "
                "periods, and a fleet accustomed to long-lived certs will have "
                "more rotations to do, done less often, whenever that shift "
                "lands. Low weight — this is about transition readiness, not "
                "today's posture."
            ),
            "remediation": (
                "No action required today. When renewing, consider whether "
                "shorter-lived issuance (and the automation to support it) is "
                "worth adopting ahead of anticipated CA/Browser Forum changes."
            ),
            "flat": 4,
            "max_deduction": 4,
        },
    },
}
