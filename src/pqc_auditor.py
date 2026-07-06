"""
PQC readiness scoring engine.

Standalone posture scorer — unlike the WAF/Bot Defense auditors this tool
was scaffolded from, there is no baseline-drift comparison here: a TLS
profile's PQC readiness is evaluated against fixed classification rules
(pqc_scoring_config), not against a peer "golden" profile on the device.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .pqc_scoring_config import (
    ALL_PROTOCOL_TOKENS,
    CIPHER_CATEGORY_KEYWORDS,
    CLASSICAL_SIGNATURE_ALGOS,
    CLASSIC_DH_GROUP_NAMES,
    DEFAULT_CIPHER_BUNDLE,
    DEFAULT_CIPHER_BUNDLE_VERSIONS,
    EXPIRING_SOON_DAYS,
    FORWARD_SECRET_PREFIXES,
    LEGACY_PROTOCOLS,
    LONG_VALIDITY_REMAINING_DAYS,
    MIN_EC_KEY_BITS,
    MIN_RSA_KEY_BITS,
    OPTIONS_DISABLE_TOKENS,
    PQC_DH_GROUP_ORDER_BUG_FIXED_MAJOR_VERSION,
    PQC_HYBRID_GROUPS,
    PQC_HYBRID_GROUPS_RECOMMENDED,
    PQC_SCORING_CONFIG,
    PQC_SIGNATURE_ALGOS,
    RECOMMENDED_RSA_KEY_BITS,
    WEAK_SIGNATURE_ALGOS,
)
from .utils import get_logger, iso_timestamp, tmos_is_unset

_log = get_logger("pqc_auditor")


@dataclass
class CertFinding:
    ref_name: str
    cert_path: str
    key_type: str = "unknown"          # rsa | ecdsa | unknown
    key_bits: Optional[int] = None
    signature_algorithm: str = "unknown"
    classification: str = "unknown"    # weak | classical | pqc | unknown

    subject: str = "unknown"
    san: str = "unknown"

    # `sys/crypto/cert` exposes expiration (notAfter) but not notBefore, so
    # remaining validity is computable but the certificate's original
    # issued-for duration is not — see pqc_scoring_config module docstring.
    expiration_raw: str = "unknown"        # original API string
    expiration_date: str = "unknown"       # normalized "YYYY-MM-DD", or "unknown" if unparseable
    days_until_expiration: Optional[int] = None  # negative = already expired
    expiry_status: str = "unknown"         # "expired" | "expiring_soon" | "ok" | "unknown"


@dataclass
class PQCResult:
    name: str
    full_path: str
    partition: str
    profile_type: str                  # "client" | "server"
    timestamp: str = field(default_factory=iso_timestamp)

    protocols_enabled: List[str] = field(default_factory=list)  # positive list, e.g. ["TLSv1.2", "TLSv1.3"]
    legacy_protocols_enabled: List[str] = field(default_factory=list)
    protocol_detection: str = "unknown"  # "tmoptions" | "explicit_fields" | "unknown"

    # Raw config values, reported regardless of which one is "active" for
    # scoring — TMOS cipherGroup and ciphers are mutually exclusive in
    # effect (whichever is set governs; the other reads "none"), but an
    # audit should show both settings as configured, not just the winner.
    cipher_group: str = "—"      # raw cipherGroup path, or "—" if not configured
    cipher_string: str = "—"     # raw ciphers value, or "—" if not configured

    cipher_source: str = "unknown"     # "cipherGroup" | "ciphers_string" | "unknown" — which one is active
    cipher_evaluation: str = "unknown"  # "pfs_only" | "mixed" | "non_pfs_only" | "unknown"
    non_pfs_ciphers: List[str] = field(default_factory=list)

    # PQC hybrid key exchange (K000161408 | K000149577 | K000157923): only
    # configurable via a Cipher Rule's dh-groups, referenced through a
    # Cipher Group — never via a traditional cipher string.
    pqc_hybrid_detected: bool = False    # a hybrid group is present in dh-groups
    pqc_hybrid_active: bool = False      # detected AND TLS 1.3 enabled AND no DH-order bug — genuinely "PQC enabled"
    pqc_hybrid_recommended: bool = False  # X25519MLKEM768 (or similar ML-KEM group) present
    pqc_hybrid_deprecated_only: bool = False  # only X25519KYBER768-style group(s), no ML-KEM
    pqc_dh_groups: List[str] = field(default_factory=list)  # raw dh-groups tokens from the resolved cipher rule(s)
    pqc_dh_group_order_issue: bool = False  # K000161411 / Bug ID 2064505 (hybrid ordered before classic group)

    # Parsed from the profile's own selfLink (?ver=X.Y.Z, present on every
    # object type seen on a live 17.5.1.5 device) — None if unparseable.
    tmos_major_version: Optional[int] = None
    # True when `ciphers: "DEFAULT"` was expanded to the known concrete
    # suite list (F5 KB K000134647) for evaluation, rather than evaluated
    # as literally configured — see pqc_scoring_config.DEFAULT_CIPHER_BUNDLE.
    cipher_default_bundle_resolved: bool = False

    cert_findings: List[CertFinding] = field(default_factory=list)
    attached_virtual_servers: Optional[List[str]] = None  # None = not evaluated

    score: float = 0.0
    raw_score: float = 0.0
    tier: str = ""
    tier_label: str = ""
    tier_color: str = ""
    has_hard_triggers: bool = False
    circuit_breakers_triggered: List[str] = field(default_factory=list)
    contributing_factors: List[Dict] = field(default_factory=list)


# ── Protocol detection ───────────────────────────────────────────────────────────

def _parse_tmos_option_set(raw) -> Optional[set]:
    """
    Parse a TMOS "multi-value enumeration" field into a lowercase token set.

    Confirmed against a real BIG-IP 17.5.1.5 client-ssl/server-ssl GET
    response: this field is named `tmOptions` (not `options`) and its
    value is a tmsh-style curly-brace string, e.g.
    '{ dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }' — not a JSON
    array. Some other TMOS versions/endpoints have been reported to return
    a plain JSON array instead (under either `tmOptions` or `options`);
    both shapes are handled. Returns None (not an empty set) when `raw` is
    absent, so callers can distinguish "field not present" from "field
    present but empty".
    """
    if raw is None:
        return None
    if isinstance(raw, list):
        return {str(t).strip().lower() for t in raw if str(t).strip()}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        text = text.strip("{}").strip()
        if not text:
            return set()
        return {tok.lower() for tok in text.split()}
    return None


def _protocol_status_map(profile: Dict) -> tuple:
    """
    Returns (status, detection_method) where status is a
    Dict["ssl3"|"tls1"|"tls1_1"|"tls1_2"|"tls1_3", bool] (True = enabled)
    or None if detection failed entirely (method="unknown" in that case).

    Handles the TMOS config shapes observed in practice:
      (a) `tmOptions` (string, curly-brace tmsh form — confirmed against a
          live BIG-IP 17.5.1.5 GET response) or `options` (JSON array) of
          "no-<proto>" disable tokens — protocol is enabled unless its
          disable token is present.
      (b) explicit per-protocol "enabled"/"disabled" fields (older/other
          TMOS versions).
    Shared by _enabled_legacy_protocols (hard-trigger check, legacy 3
    only) and _enabled_protocol_versions (full positive listing, all 5).
    """
    disabled = _parse_tmos_option_set(profile.get("tmOptions"))
    if disabled is None:
        disabled = _parse_tmos_option_set(profile.get("options"))
    if disabled is not None:
        status = {
            proto: disable_token not in disabled
            for proto, (disable_token, _label) in ALL_PROTOCOL_TOKENS.items()
        }
        return status, "tmoptions"

    explicit_present = any(proto in profile for proto in ALL_PROTOCOL_TOKENS)
    if explicit_present:
        status = {
            proto: str(profile.get(proto, "disabled")).lower() == "enabled"
            for proto in ALL_PROTOCOL_TOKENS
        }
        return status, "explicit_fields"

    return None, "unknown"


def _enabled_legacy_protocols(profile: Dict) -> tuple:
    """
    Returns (legacy_enabled: list[str], detection_method: str) — proto
    keys ("ssl3"/"tls1"/"tls1_1") currently enabled, for the
    LEGACY_PROTOCOL_ENABLED hard trigger. Falls back to "unknown" (empty
    list) when detection fails — callers must not treat empty as
    "confirmed safe".
    """
    status, method = _protocol_status_map(profile)
    if status is None:
        return [], "unknown"
    legacy_enabled = [proto for proto in OPTIONS_DISABLE_TOKENS if status.get(proto)]
    return legacy_enabled, method


def _enabled_protocol_versions(profile: Dict) -> tuple:
    """
    Returns (enabled_labels: list[str], detection_method: str) — the full
    positive listing of enabled TLS/SSL versions in human-readable form,
    e.g. ["TLSv1.2", "TLSv1.3"], covering all five versions (not just the
    legacy three). Falls back to "unknown" (empty list) when detection
    fails.
    """
    status, method = _protocol_status_map(profile)
    if status is None:
        return [], "unknown"
    enabled_labels = [
        label for proto, (_token, label) in ALL_PROTOCOL_TOKENS.items()
        if status.get(proto)
    ]
    return enabled_labels, method


# ── Cipher detection ──────────────────────────────────────────────────────────────

_SELFLINK_VERSION_RE = re.compile(r'[?&]ver=(\d+)\.(\d+)\.(\d+)')
_SELFLINK_MAJOR_VERSION_RE = re.compile(r'[?&]ver=(\d+)\.')


def _tmos_version_tuple(profile: Dict) -> Optional[tuple]:
    """
    TMOS embeds the running version in every object's `selfLink` as a
    `?ver=X.Y.Z.B` query parameter — confirmed present on client-ssl/
    server-ssl profiles (and certs, keys, partitions) on a live 17.5.1.5
    device. Returns (major, minor, point) as ints, or None if selfLink is
    absent/unparseable.
    """
    self_link = str(profile.get("selfLink") or "")
    match = _SELFLINK_VERSION_RE.search(self_link)
    return tuple(int(g) for g in match.groups()) if match else None


def _tmos_major_version(profile: Dict) -> Optional[int]:
    """
    Major-version-only convenience wrapper around _tmos_version_tuple, used
    to gate version-specific behavior (e.g. resolving `ciphers: "DEFAULT"`
    to its known concrete suite list) without an extra API call.
    """
    version = _tmos_version_tuple(profile)
    if version is not None:
        return version[0]
    match = _SELFLINK_MAJOR_VERSION_RE.search(str(profile.get("selfLink") or ""))
    return int(match.group(1)) if match else None


def _classify_cipher_string(cipher_str: str, tmos_major_version: Optional[int] = None) -> tuple:
    """
    Split an OpenSSL-style ':'-joined cipher string and classify each
    suite as forward-secret or not.

    Returns (evaluation, non_pfs_list, pqc_hybrid_detected). Cipher macro
    strings that can't be resolved without TMOS's own cipher-string parser
    (e.g. "NATIVE", "COMPAT", "!SSLv3:ECDHE+AES-GCM") yield
    evaluation="unknown" — this tool does not attempt to reimplement
    TMOS's cipher macro expansion in general.

    The one exception is "DEFAULT": when `tmos_major_version` is a version
    this tool has a confirmed concrete cipher list for (see
    pqc_scoring_config.DEFAULT_CIPHER_BUNDLE_VERSIONS — currently 17.x and
    21.x, per F5 KB K000134647), "DEFAULT" is expanded to that list and
    evaluated normally instead of being treated as unresolvable. On any
    other/unknown version it still yields "unknown" rather than assuming
    the 17.x/21.x list applies.
    """
    if tmos_is_unset(cipher_str):
        return "unknown", [], False

    normalized = cipher_str.strip().upper()
    if normalized == "DEFAULT" and tmos_major_version in DEFAULT_CIPHER_BUNDLE_VERSIONS:
        suites = list(DEFAULT_CIPHER_BUNDLE)
    elif normalized in {"DEFAULT", "NATIVE", "COMPAT"}:
        return "unknown", [], False
    else:
        suites = [s.strip() for s in cipher_str.split(":") if s.strip()]
        # A cipher string containing macro operators (!, +, @, -) beyond
        # plain suite names is not reliably parseable without TMOS's resolver.
        if any(any(ch in s for ch in "!+@") for s in suites):
            return "unknown", [], False
        # TMOS category/macro keywords (e.g. "ECDHE", "AES-GCM", "CC_STIP",
        # "fips" — confirmed via live stock cipher rules f5-ecc/f5-aes/
        # f5-cc-stip/f5-fips) are not literal suite names, so per-suite
        # forward-secrecy prefix matching cannot apply to them. Treat a
        # cipher string composed entirely of such tokens as unresolvable
        # rather than misreading e.g. bare "ECDHE" as a non-PFS suite.
        if suites and all(s.lower() in CIPHER_CATEGORY_KEYWORDS for s in suites):
            return "unknown", [], False

    # PQC-hybrid key-exchange group tokens (e.g. "x25519_mlkem768") are not
    # cipher suite names — they're ephemeral KEM-based key exchange and are
    # forward-secret by construction, so exclude them from the non-PFS check.
    non_pfs = [
        s for s in suites
        if s.lower() not in PQC_HYBRID_GROUPS and not s.upper().startswith(FORWARD_SECRET_PREFIXES)
    ]
    pqc_hybrid = any(s.lower() in PQC_HYBRID_GROUPS for s in suites)
    if not suites:
        return "unknown", [], False
    if non_pfs:
        evaluation = "non_pfs_only" if len(non_pfs) == len(suites) else "mixed"
    else:
        evaluation = "pfs_only"
    return evaluation, non_pfs, pqc_hybrid


@dataclass
class CipherGroupEvaluation:
    evaluation: str = "unknown"          # pfs_only | mixed | non_pfs_only | unknown
    non_pfs: List[str] = field(default_factory=list)
    pqc_hybrid_detected: bool = False
    pqc_hybrid_recommended: bool = False
    pqc_hybrid_deprecated_only: bool = False
    dh_groups: List[str] = field(default_factory=list)
    dh_group_order_issue: bool = False


def _rule_dh_groups(rule: Dict) -> List[str]:
    """
    `dhGroups` confirmed as the REST field name via a live
    GET /mgmt/tm/ltm/cipher/rule capture (e.g. `/Common/PQC` returning
    `"dhGroups": "X25519MLKEM768:DEFAULT"`). Defensive fallbacks are kept
    in case a differently-cased device response is ever seen.
    """
    raw = rule.get("dhGroups") or rule.get("dhGroup") or rule.get("dh_groups") or rule.get("dh-groups")
    if not raw:
        return []
    if isinstance(raw, list):
        return [str(g).strip() for g in raw if str(g).strip()]
    return [g.strip() for g in str(raw).split(":") if g.strip()]


def _dh_group_order_issue(lowered_dh_groups: List[str], tmos_version: Optional[tuple]) -> bool:
    """
    K000161411 / Bug ID 2064505: on TMOS versions prior to 21.x, a hybrid
    KEM group ordered *before* a classic DH/ECDHE group in the same
    dh-groups list causes TLS 1.2 handshake failures. Fixed in 21.x — an
    unknown version is treated conservatively (still checked), but a
    confirmed >=21.x version suppresses the finding.
    """
    hybrid_indices = [i for i, g in enumerate(lowered_dh_groups) if g in PQC_HYBRID_GROUPS]
    classic_indices = [i for i, g in enumerate(lowered_dh_groups) if g in CLASSIC_DH_GROUP_NAMES]
    if not hybrid_indices or not classic_indices:
        return False
    order_bug = min(hybrid_indices) < min(classic_indices)
    if tmos_version is not None and tmos_version[0] >= PQC_DH_GROUP_ORDER_BUG_FIXED_MAJOR_VERSION:
        return False
    return order_bug


def _worst_cipher_evaluation(evaluations: List[str]) -> str:
    non_unknown = [e for e in evaluations if e != "unknown"]
    if not non_unknown:
        return "unknown"
    if all(e == "pfs_only" for e in non_unknown):
        return "pfs_only"
    if all(e == "non_pfs_only" for e in non_unknown):
        return "non_pfs_only"
    return "mixed"


def _classify_cipher_group(
    group: Dict,
    rule_index: Dict[str, Dict],
    tmos_version: Optional[tuple],
) -> CipherGroupEvaluation:
    """
    Resolves a cipher group's `allow` list against the cipher-rule index
    and evaluates both cipher forward-secrecy (via each rule's own
    `cipher` field, reusing _classify_cipher_string) and PQC-hybrid key
    exchange (via each rule's `dh-groups` — never the cipher string; see
    K000161408 | K000149577 | K000157923).
    """
    result = CipherGroupEvaluation()
    allow = group.get("allow", [])
    # TMOS has been observed to return `allow` as either a plain list of
    # {"name": ...} refs or an expanded {"items": [...]} subcollection —
    # handle both rather than assuming one.
    if isinstance(allow, dict):
        allow = allow.get("items", [])
    # Confirmed via live GET /mgmt/tm/ltm/cipher/group capture: each `allow`
    # entry carries a bare `name` plus its own `partition` field, NOT a
    # fullPath — but rule_index is keyed by fullPath (e.g. "/Common/PQC_CipherRule"),
    # so the fullPath must be built here the same way
    # crypto_inventory.vs_profile_full_path() does for SSL-profile refs.
    group_partition = group.get("partition", "Common")
    rule_refs = []
    rule_names = []
    for r in allow:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        rule_names.append(r["name"])
        full_path = r.get("fullPath") or f"/{r.get('partition', group_partition)}/{r['name']}"
        rule_refs.append(full_path)
    if not rule_refs:
        return result

    resolved_rules = [rule_index[ref] for ref in rule_refs if ref in rule_index]
    if not resolved_rules:
        # Cipher rules weren't discoverable/resolvable (e.g. insufficient
        # account permissions) — fall back to a name heuristic rather than
        # reporting "unknown" outright.
        suspect_non_pfs = [
            n for n in rule_names
            if "rsa" in n.lower() and "ecdhe" not in n.lower() and "dhe" not in n.lower()
        ]
        if suspect_non_pfs:
            result.evaluation = "mixed"
            result.non_pfs = suspect_non_pfs
        return result

    evaluations: List[str] = []
    all_non_pfs: List[str] = []
    all_dh_groups: List[str] = []
    for rule in resolved_rules:
        evaluation, non_pfs, _legacy_flag = _classify_cipher_string(
            rule.get("cipher", ""), tmos_version[0] if tmos_version else None
        )
        evaluations.append(evaluation)
        all_non_pfs.extend(non_pfs)
        all_dh_groups.extend(_rule_dh_groups(rule))

    result.evaluation = _worst_cipher_evaluation(evaluations)
    result.non_pfs = all_non_pfs
    result.dh_groups = all_dh_groups

    lowered_dh = [g.lower() for g in all_dh_groups]
    result.pqc_hybrid_detected = any(g in PQC_HYBRID_GROUPS for g in lowered_dh)
    result.pqc_hybrid_recommended = any(g in PQC_HYBRID_GROUPS_RECOMMENDED for g in lowered_dh)
    result.pqc_hybrid_deprecated_only = result.pqc_hybrid_detected and not result.pqc_hybrid_recommended
    result.dh_group_order_issue = _dh_group_order_issue(lowered_dh, tmos_version)

    return result


# ── Cert classification ────────────────────────────────────────────────────────────

def _normalize_key_type(raw) -> str:
    """
    Normalizes both `sys/crypto/key`'s keyType (e.g. "rsa-private") and
    `sys/crypto/cert`'s apiRawValues.publicKeyType (e.g. "RSA") to a plain
    "rsa" | "ecdsa" | "unknown".
    """
    text = str(raw or "").lower()
    if "rsa" in text:
        return "rsa"
    if "ec" in text:  # covers "ecdsa", "ec-private", etc.
        return "ecdsa"
    return "unknown"


def _parse_tmos_cert_expiration(raw) -> Optional[datetime]:
    """
    Parse `sys/crypto/cert`'s `expiration` field — an OpenSSL ASN1_TIME
    print string, e.g. "Jul  3 15:14:03 2027 GMT" (confirmed against a
    live BIG-IP 17.5.1.5 GET response; note OpenSSL space-pads single-digit
    days rather than zero-padding them — Python's %d handles that form).
    Returns a timezone-aware UTC datetime, or None if absent/unparseable —
    callers must not treat None as "does not expire".
    """
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.upper().endswith("GMT"):
        text = text[:-3].strip()
    try:
        dt = datetime.strptime(text, "%b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc)


def _classify_cert(
    ref_name: str,
    cert_path: str,
    cert_obj: Optional[Dict],
    key_obj: Optional[Dict] = None,
) -> CertFinding:
    from .crypto_inventory import compose_cert_subject, extract_cert_san

    finding = CertFinding(ref_name=ref_name, cert_path=cert_path)
    if not cert_obj:
        return finding

    api_raw = cert_obj.get("apiRawValues") or {}

    # Key size/type: prefer the dedicated sys/crypto/key object (more
    # authoritative — a cert's cert/key certKeyChain references can point
    # at differently-named objects) and fall back to the cert's own
    # apiRawValues copy.
    key_bits_raw = (key_obj or {}).get("keySize") or api_raw.get("certificateKeySize") or cert_obj.get("keySize")
    finding.key_bits = (
        int(key_bits_raw) if isinstance(key_bits_raw, (int, float, str)) and str(key_bits_raw).isdigit() else None
    )
    key_type_raw = (key_obj or {}).get("keyType") or api_raw.get("publicKeyType") or cert_obj.get("keyType")
    finding.key_type = _normalize_key_type(key_type_raw)

    # sys/crypto/cert does not expose a signature algorithm field on a
    # confirmed live 17.5.1.5 device — these fallbacks are kept in case
    # another TMOS version/endpoint does.
    sig_algo_raw = str(
        cert_obj.get("signatureAlgorithm")
        or cert_obj.get("subjectSignatureAlgorithm")
        or api_raw.get("signatureAlgorithm")
        or ""
    ).lower()
    finding.signature_algorithm = sig_algo_raw or "unknown"

    if sig_algo_raw in PQC_SIGNATURE_ALGOS:
        finding.classification = "pqc"
    elif sig_algo_raw in WEAK_SIGNATURE_ALGOS:
        finding.classification = "weak"
    elif sig_algo_raw in CLASSICAL_SIGNATURE_ALGOS:
        finding.classification = "classical"
    else:
        finding.classification = "unknown"

    finding.subject = compose_cert_subject(cert_obj)
    finding.san = extract_cert_san(cert_obj)

    expiration_raw = api_raw.get("expiration") or cert_obj.get("expiration")
    if expiration_raw:
        finding.expiration_raw = str(expiration_raw)
    exp_dt = _parse_tmos_cert_expiration(expiration_raw)
    if exp_dt is not None:
        finding.expiration_date = exp_dt.strftime("%Y-%m-%d")
        days = (exp_dt - datetime.now(timezone.utc)).days
        finding.days_until_expiration = days
        if days < 0:
            finding.expiry_status = "expired"
        elif days <= EXPIRING_SOON_DAYS:
            finding.expiry_status = "expiring_soon"
        else:
            finding.expiry_status = "ok"

    return finding


def _resolve_cert_findings(
    profile: Dict,
    cert_index: Dict[str, Dict],
    key_index: Dict[str, Dict],
) -> List[CertFinding]:
    from .crypto_inventory import lookup_cert, lookup_key

    chain = profile.get("certKeyChain", [])
    if not isinstance(chain, list) or not chain:
        # Older TMOS versions / simpler configs may only populate the
        # profile-level `cert`/`key` fields rather than certKeyChain.
        top_level_cert = profile.get("cert")
        if not tmos_is_unset(top_level_cert):
            chain = [{"name": "default", "cert": top_level_cert, "key": profile.get("key")}]
        else:
            return []

    findings = []
    for entry in chain:
        cert_ref = entry.get("cert", "")
        key_ref = entry.get("key", "")
        cert_obj = lookup_cert(cert_index, cert_ref)
        key_obj = lookup_key(key_index, key_ref) if key_ref and not tmos_is_unset(key_ref) else None
        findings.append(_classify_cert(entry.get("name", "default"), cert_ref, cert_obj, key_obj))
    return findings


# ── Scoring ────────────────────────────────────────────────────────────────────────

def score_ssl_profile(
    profile: Dict,
    profile_type: str,
    cert_index: Dict[str, Dict],
    cipher_group_index: Dict[str, Dict],
    attached_virtual_servers: Optional[List[str]] = None,
    green_threshold: float = 85.0,
    key_index: Optional[Dict[str, Dict]] = None,
    cipher_rule_index: Optional[Dict[str, Dict]] = None,
) -> PQCResult:
    full_path = profile.get("fullPath", profile.get("name", "unknown"))
    partition = full_path.strip("/").split("/")[0] if full_path != "unknown" else "Common"

    result = PQCResult(
        name=profile.get("name", "unknown"),
        full_path=full_path,
        partition=partition,
        profile_type=profile_type,
        attached_virtual_servers=attached_virtual_servers,
    )

    legacy_enabled, detection_method = _enabled_legacy_protocols(profile)
    result.legacy_protocols_enabled = legacy_enabled
    result.protocol_detection = detection_method
    result.protocols_enabled, _ = _enabled_protocol_versions(profile)
    result.tmos_major_version = _tmos_major_version(profile)
    tmos_version = _tmos_version_tuple(profile)

    cipher_group_path = profile.get("cipherGroup")
    result.cipher_group = cipher_group_path if not tmos_is_unset(cipher_group_path) else "—"
    ciphers_raw = profile.get("ciphers")
    result.cipher_string = ciphers_raw if not tmos_is_unset(ciphers_raw) else "—"

    if not tmos_is_unset(cipher_group_path) and cipher_group_path in cipher_group_index:
        result.cipher_source = "cipherGroup"
        group_eval = _classify_cipher_group(
            cipher_group_index[cipher_group_path], cipher_rule_index or {}, tmos_version
        )
        result.cipher_evaluation = group_eval.evaluation
        result.non_pfs_ciphers = group_eval.non_pfs
        result.pqc_hybrid_detected = group_eval.pqc_hybrid_detected
        result.pqc_hybrid_recommended = group_eval.pqc_hybrid_recommended
        result.pqc_hybrid_deprecated_only = group_eval.pqc_hybrid_deprecated_only
        result.pqc_dh_groups = group_eval.dh_groups
        result.pqc_dh_group_order_issue = group_eval.dh_group_order_issue
    else:
        result.cipher_source = "ciphers_string"
        # PQC hybrid key exchange cannot be configured via a traditional
        # cipher string (K000161408 | K000149577 | K000157923) — the third
        # return value here is effectively always False in practice; PQC
        # detection happens exclusively through the cipher-group/rule path
        # above.
        evaluation, non_pfs, pqc_hybrid = _classify_cipher_string(
            profile.get("ciphers", ""), result.tmos_major_version
        )
        result.cipher_evaluation = evaluation
        result.non_pfs_ciphers = non_pfs
        result.pqc_hybrid_detected = pqc_hybrid
        result.cipher_default_bundle_resolved = (
            not tmos_is_unset(ciphers_raw)
            and str(ciphers_raw).strip().upper() == "DEFAULT"
            and result.tmos_major_version in DEFAULT_CIPHER_BUNDLE_VERSIONS
        )

    # PQC is only compatible with TLS 1.3 (K000161408 etc.) — a hybrid
    # group configured with TLS 1.3 disabled is a broken rollout, not a
    # genuinely active one.
    result.pqc_hybrid_active = result.pqc_hybrid_detected and ("TLSv1.3" in result.protocols_enabled)

    result.cert_findings = _resolve_cert_findings(profile, cert_index, key_index or {})

    _compute_score(result, green_threshold)
    return result


def _compute_score(result: PQCResult, green_threshold: float) -> None:
    cfg = PQC_SCORING_CONFIG
    cats = cfg["categories"]
    hard_trigger_cap = int(cfg["hard_trigger_cap"])

    hard_trigger_keys: List[str] = []
    contributing: List[Dict] = []
    total_deduction = 0.0

    def _add(cat_key: str, deduction: float, description: str) -> None:
        nonlocal total_deduction
        cat_cfg = cats[cat_key]
        total_deduction += deduction
        contributing.append({
            "category": cat_key,
            "label": cat_cfg["label"],
            "description": description or cat_cfg["description"],
            "remediation": cat_cfg["remediation"],
            "deduction": deduction,
        })

    # ── Hard triggers ─────────────────────────────────────────────────────────
    if result.legacy_protocols_enabled:
        hard_trigger_keys.append("LEGACY_PROTOCOL_ENABLED")

    weak_key_certs = [c for c in result.cert_findings if c.key_bits and c.key_type == "rsa" and c.key_bits < MIN_RSA_KEY_BITS]
    if weak_key_certs:
        hard_trigger_keys.append("WEAK_RSA_KEY_SIZE")

    weak_sig_certs = [c for c in result.cert_findings if c.classification == "weak"]
    if weak_sig_certs:
        hard_trigger_keys.append("WEAK_SIGNATURE_ALGORITHM")

    expired_certs = [c for c in result.cert_findings if c.expiry_status == "expired"]
    if expired_certs:
        hard_trigger_keys.append("CERT_EXPIRED")

    # K000161411 / Bug ID 2064505: hybrid KEM group ordered before the
    # classic DH group causes active TLS 1.2 handshake failures on TMOS
    # < 21.x — only relevant if this profile still has TLS 1.2 enabled.
    if result.pqc_dh_group_order_issue and "TLSv1.2" in result.protocols_enabled:
        hard_trigger_keys.append("PQC_DH_GROUP_ORDER_BUG")

    # ── Standalone signals ────────────────────────────────────────────────────
    if result.cipher_evaluation in ("non_pfs_only", "mixed"):
        n = len(result.non_pfs_ciphers)
        _add(
            "no_forward_secrecy",
            float(cats["no_forward_secrecy"]["flat"]),
            f"{n} non-forward-secret cipher suite(s)/rule(s) permitted: "
            f"{', '.join(result.non_pfs_ciphers[:5])}" + (" …" if n > 5 else ""),
        )

    recommended_gap_certs = [
        c for c in result.cert_findings
        if c.key_bits and c.key_type == "rsa" and MIN_RSA_KEY_BITS <= c.key_bits < RECOMMENDED_RSA_KEY_BITS
    ]
    if recommended_gap_certs:
        _add(
            "rsa_key_below_recommended",
            float(cats["rsa_key_below_recommended"]["flat"]),
            f"{len(recommended_gap_certs)} certificate(s) using {recommended_gap_certs[0].key_bits}-bit RSA.",
        )

    classical_sig_certs = [c for c in result.cert_findings if c.classification == "classical"]
    if classical_sig_certs:
        _add(
            "classical_signature_only",
            float(cats["classical_signature_only"]["flat"]),
            f"{len(classical_sig_certs)} certificate(s) signed with a strong classical algorithm "
            f"({classical_sig_certs[0].signature_algorithm}).",
        )

    unknown_certs = [c for c in result.cert_findings if c.classification == "unknown" and c.cert_path]
    if unknown_certs:
        # `classification` is driven solely by signature-algorithm
        # resolvability, but key_bits is tracked independently (it comes
        # from the dedicated sys/crypto/key object and is present on every
        # confirmed live capture even when signature algorithm never is) —
        # a single "keySize/signatureAlgorithm" message would wrongly imply
        # key size is also uncertain for certs where it's actually known
        # and already being scored (see rsa_key_below_recommended above).
        missing_both = [c for c in unknown_certs if c.key_bits is None]
        sig_only = [c for c in unknown_certs if c.key_bits is not None]
        if sig_only and not missing_both:
            desc = (
                f"{len(sig_only)} certificate(s) had no signature algorithm reported by the API "
                f"(key size was reported separately and evaluated above)."
            )
        elif missing_both and not sig_only:
            desc = f"{len(missing_both)} certificate(s) had neither key size nor signature algorithm reported by the API."
        else:
            desc = (
                f"{len(sig_only)} certificate(s) had no signature algorithm reported (key size was available); "
                f"{len(missing_both)} certificate(s) had neither key size nor signature algorithm reported."
            )
        _add("cert_metadata_unknown", float(cats["cert_metadata_unknown"]["flat"]), desc)

    expiring_soon_certs = [c for c in result.cert_findings if c.expiry_status == "expiring_soon"]
    if expiring_soon_certs:
        soonest = min(c.days_until_expiration for c in expiring_soon_certs)
        _add(
            "cert_expiring_soon",
            float(cats["cert_expiring_soon"]["flat"]),
            f"{len(expiring_soon_certs)} certificate(s) expiring within {EXPIRING_SOON_DAYS} days "
            f"(soonest: {soonest} day(s)).",
        )

    long_validity_certs = [
        c for c in result.cert_findings
        if c.days_until_expiration is not None and c.days_until_expiration > LONG_VALIDITY_REMAINING_DAYS
    ]
    if long_validity_certs:
        _add(
            "cert_long_remaining_validity",
            float(cats["cert_long_remaining_validity"]["flat"]),
            f"{len(long_validity_certs)} certificate(s) with more than "
            f"{LONG_VALIDITY_REMAINING_DAYS} days of validity remaining.",
        )

    # PQC hybrid status — mutually exclusive states, most-specific first:
    if result.pqc_hybrid_detected and not result.pqc_hybrid_active:
        _add(
            "pqc_hybrid_inactive_tls13_disabled",
            float(cats["pqc_hybrid_inactive_tls13_disabled"]["flat"]),
            f"dh-groups {':'.join(result.pqc_dh_groups)} configured but TLS 1.3 is disabled "
            "on this profile — the hybrid key exchange can never be negotiated.",
        )
    elif result.pqc_hybrid_active and result.pqc_hybrid_deprecated_only:
        _add(
            "pqc_hybrid_deprecated_group",
            float(cats["pqc_hybrid_deprecated_group"]["flat"]),
            f"dh-groups {':'.join(result.pqc_dh_groups)} — only the deprecated X25519KYBER768 "
            "group is present, no ML-KEM (X25519MLKEM768) group.",
        )
    elif not result.pqc_hybrid_active:
        _add(
            "no_pqc_hybrid_support",
            float(cats["no_pqc_hybrid_support"]["flat"]),
            "No PQC-hybrid key exchange group detected in the cipher rule's dh-groups.",
        )
    # else: hybrid active with a recommended (ML-KEM) group and TLS 1.3
    # enabled — fully "PQC enabled" per current guidance, no deduction.

    raw_score = max(0.0, round(100.0 - total_deduction, 1))
    final_score = raw_score if not hard_trigger_keys else min(raw_score, float(hard_trigger_cap))

    # The top band is named/labeled around PQC-hybrid readiness — a profile
    # must not be able to reach it purely on classical hygiene. Only a
    # genuinely active PQC-hybrid configuration (dh-groups present AND
    # TLS 1.3 enabled) unlocks it — a hybrid group configured with TLS 1.3
    # disabled is non-functional and must not count.
    if not result.pqc_hybrid_active:
        final_score = min(final_score, float(green_threshold) - 1.0)

    tier = _score_to_band(final_score, bool(hard_trigger_keys), green_threshold)

    contributing.sort(key=lambda x: x["deduction"], reverse=True)

    trigger_cfg = cfg.get("hard_triggers", {})
    result.circuit_breakers_triggered = [trigger_cfg[k]["label"] for k in hard_trigger_keys]
    result.has_hard_triggers = bool(hard_trigger_keys)
    result.raw_score = raw_score
    result.score = final_score
    result.tier = tier["name"]
    result.tier_label = tier["label"]
    result.tier_color = tier["color"]
    result.contributing_factors = contributing


def _score_to_band(score: float, has_hard_trigger: bool, green_threshold: float) -> Dict:
    bands = [dict(b) for b in PQC_SCORING_CONFIG["bands"]]
    if green_threshold != 85.0:
        g_min = max(0, min(100, green_threshold))
        for band in bands:
            if band["name"] == "PQC_READY":
                band["min"] = g_min
            if band["name"] == "CLASSICAL_HARDENED":
                band["max"] = max(64, g_min - 1)
    chosen = bands[0]
    for band in bands:
        if band["min"] <= score <= band["max"]:
            chosen = band
            break
    return chosen


# ── Orchestration ─────────────────────────────────────────────────────────────────

def audit_device(
    client=None,
    green_threshold: float = 85.0,
    evaluate_virtual_servers: bool = True,
    bundle=None,
) -> List[PQCResult]:
    """
    Score every client-ssl and server-ssl profile on the device.

    Pass a pre-fetched `crypto_inventory.CryptoDiscoveryBundle` via
    `bundle` to reuse a discovery pass already done elsewhere (e.g. for
    the SSL endpoint inventory table) instead of issuing duplicate GETs.
    When `bundle` is omitted, `client` is required and discovery runs
    here. Imports are local to avoid a hard dependency between
    crypto_inventory and pqc_auditor for callers that only need one.
    """
    from . import crypto_inventory as inv

    if bundle is None:
        if client is None:
            raise ValueError("audit_device requires either `client` or a pre-fetched `bundle`.")
        bundle = inv.discover_all(client, evaluate_virtual_servers=evaluate_virtual_servers)

    vs_list = bundle.virtual_servers if bundle.virtual_servers_evaluated else None

    results: List[PQCResult] = []
    for profile in bundle.client_ssl_profiles:
        attached = (
            inv.profiles_using_cert(vs_list, profile.get("fullPath", profile.get("name", "")))
            if vs_list is not None else None
        )
        results.append(score_ssl_profile(
            profile, "client", bundle.cert_index, bundle.cipher_group_index, attached, green_threshold,
            key_index=bundle.key_index, cipher_rule_index=bundle.cipher_rule_index,
        ))

    for profile in bundle.server_ssl_profiles:
        attached = (
            inv.profiles_using_cert(vs_list, profile.get("fullPath", profile.get("name", "")))
            if vs_list is not None else None
        )
        results.append(score_ssl_profile(
            profile, "server", bundle.cert_index, bundle.cipher_group_index, attached, green_threshold,
            key_index=bundle.key_index, cipher_rule_index=bundle.cipher_rule_index,
        ))

    _log.info("Scored %d SSL profile(s) total.", len(results))
    return results
