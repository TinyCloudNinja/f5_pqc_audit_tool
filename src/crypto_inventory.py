"""
Read-only discovery of TLS/crypto configuration objects from a BIG-IP device
via iControl REST.

Everything here is a thin GET wrapper — no exports, no config changes.
Field availability varies across TMOS versions; every accessor treats
missing/renamed fields as "unknown" rather than raising, and callers should
be prepared for absent data (see README "Known limitations").

Certificate/key metadata is confirmed (via live GET captures against a
BIG-IP 17.5.1.5 device) to live at `/mgmt/tm/sys/crypto/cert` and
`/mgmt/tm/sys/crypto/key` — two separate objects, not the single
`/mgmt/tm/sys/file/ssl-cert` object this tool originally assumed. The cert
object carries subject/SAN/expiration/issuer fields plus a redundant copy
of key size/type under `apiRawValues`; the key object is the more
authoritative source for the private key's own size/type. Both are keyed
by the same fullPath-as-name convention (e.g. "/Common/my-selfsigned-cert")
that a profile's certKeyChain `cert`/`key` entries reference directly, with
no ".crt"/".key" suffix — unlike `sys/file/ssl-cert`, which does use one.

Partition handling: like the sibling f5_aWAF_Policy_Audit tool's
virtual_server_inventory.py, an unfiltered GET against a `tm/ltm`/`tm/sys`
collection returns objects across every partition the authenticated
account can see in one call — TMOS does not scope collection GETs to a
single "current partition" the way the tmsh shell does. Virtual servers,
client-ssl/server-ssl profiles, and certificates configured in any
partition (not just /Common) are therefore already included without extra
per-partition requests. What this module adds on top of that is (a) an
optional client-side `partitions` allowlist (mirroring the sibling tool's
`partitions` filter) so a caller can scope a run to a subset, and (b) a
discovered-partition list plus a coverage cross-check so a run can report
which partitions were actually observed with SSL-related objects — surfacing
rather than silently hiding the case where an account's Partition Access
role restricts visibility to less than "All Partitions".
"""
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from .bigip_client import BigIPClient
from .utils import get_logger

_log = get_logger("crypto_inventory")

CLIENT_SSL_PATH = "/mgmt/tm/ltm/profile/client-ssl"
SERVER_SSL_PATH = "/mgmt/tm/ltm/profile/server-ssl"
CIPHER_RULE_PATH = "/mgmt/tm/ltm/cipher/rule"
CIPHER_GROUP_PATH = "/mgmt/tm/ltm/cipher/group"
CRYPTO_CERT_PATH = "/mgmt/tm/sys/crypto/cert"
CRYPTO_KEY_PATH = "/mgmt/tm/sys/crypto/key"
VIRTUAL_PATH = "/mgmt/tm/ltm/virtual"
# Confirmed against a live BIG-IP 17.5.1.5 GET response — the partition
# collection lives under `auth`, not `sys` as originally assumed, and each
# item's `fullPath` is the bare partition name with no leading slash
# (e.g. "AWS", "Common") — unlike every other object type in this module.
PARTITION_PATH = "/mgmt/tm/auth/partition"

_UNKNOWN = "Unknown — not reported by API"


def _partition_of(item: Dict) -> str:
    """
    Most collections carry an explicit `partition` field, but
    `sys/crypto/cert`/`sys/crypto/key` objects do not — their `name` and
    `fullPath` are themselves the full "/Partition/object" path, so the
    partition has to be parsed out of that instead.
    """
    partition = item.get("partition")
    if partition:
        return str(partition)
    full_path = str(item.get("fullPath") or item.get("name") or "").strip()
    if full_path.startswith("/"):
        segment = full_path.strip("/").split("/", 1)
        if segment and segment[0]:
            return segment[0]
    return "Common"


def _filter_by_partition(items: List[Dict], partition_filter: Optional[Iterable[str]]) -> List[Dict]:
    """Client-side partition allowlist filter — pass-through when None/empty."""
    if not partition_filter:
        return items
    allowed = {str(p).strip() for p in partition_filter if str(p).strip()}
    if not allowed:
        return items
    return [item for item in items if _partition_of(item) in allowed]


def discover_partitions(client: BigIPClient) -> List[str]:
    """
    Enumerate every partition defined on the device (GET /mgmt/tm/auth/partition).

    Used for coverage reporting/cross-checking and as the default
    `--partitions` universe, not for per-partition looping — see module
    docstring for why an unfiltered collection GET already spans
    partitions. Returns [] (rather than raising) if the endpoint is
    unreachable for this account's role; callers must treat an empty
    result as "could not enumerate", not "device has zero partitions".
    """
    try:
        raw = client.get_all(PARTITION_PATH)
    except Exception as exc:
        _log.warning("Could not enumerate partitions via %s: %s", PARTITION_PATH, exc)
        return []
    names = sorted({str(p.get("name") or "").strip() for p in raw if str(p.get("name") or "").strip()})
    _log.info("Discovered %d partition(s): %s", len(names), ", ".join(names) if names else "(none)")
    return names


def discover_client_ssl_profiles(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """All client-ssl (termination) profiles, optionally restricted to `partitions`."""
    profiles = _filter_by_partition(client.get_all(CLIENT_SSL_PATH), partitions)
    _log.info("Discovered %d client-ssl profile(s).", len(profiles))
    return profiles


def discover_server_ssl_profiles(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """All server-ssl (re-encryption to backend) profiles, optionally restricted to `partitions`."""
    profiles = _filter_by_partition(client.get_all(SERVER_SSL_PATH), partitions)
    _log.info("Discovered %d server-ssl profile(s).", len(profiles))
    return profiles


def discover_cipher_rules(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """
    Modern (TMOS 13+) cipher rule objects, referenced by cipher groups'
    `allow` lists. Per F5's PQC configuration guidance (K000161408 |
    K000149577 | K000157923), a cipher rule's `dh-groups` field (REST
    field name not yet confirmed against a live device — see
    pqc_auditor._rule_dh_groups) is the *only* place PQC hybrid key
    exchange (e.g. X25519MLKEM768) can be configured; it cannot be set via
    a traditional cipher string on the profile.
    """
    rules = _filter_by_partition(client.get_all(CIPHER_RULE_PATH), partitions)
    _log.info("Discovered %d cipher rule(s).", len(rules))
    return rules


def discover_cipher_groups(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """Cipher group objects; profiles reference these via cipherGroup."""
    groups = _filter_by_partition(client.get_all(CIPHER_GROUP_PATH), partitions)
    _log.info("Discovered %d cipher group(s).", len(groups))
    return groups


def discover_crypto_certs(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """
    Certificate metadata: subject fields (commonName/organization/ou/state/
    country/emailAddress), subjectAlternativeName, issuer, expiration, and
    key size/type duplicated under `apiRawValues`. Confirmed against a live
    BIG-IP 17.5.1.5 GET response — this endpoint does not return a
    signature algorithm field, so signature classification stays "unknown"
    on real devices until/unless a TMOS version exposes one.
    """
    certs = _filter_by_partition(client.get_all(CRYPTO_CERT_PATH), partitions)
    _log.info("Discovered %d certificate object(s).", len(certs))
    return certs


def discover_crypto_keys(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """
    Private key metadata: keySize, keyType (e.g. "rsa-private"),
    securityType. The more authoritative source for key size/type than the
    cert object's `apiRawValues` copy, since a cert's `cert`/`key`
    certKeyChain references can point at differently-named objects.
    """
    keys = _filter_by_partition(client.get_all(CRYPTO_KEY_PATH), partitions)
    _log.info("Discovered %d key object(s).", len(keys))
    return keys


def discover_virtual_servers(client: BigIPClient, partitions: Optional[Iterable[str]] = None) -> List[Dict]:
    """
    Virtual servers, expanded with their profile references, so profiles
    can be cross-referenced to the traffic paths that use them (an
    unattached client-ssl profile is lower-priority to remediate, and the
    SSL endpoint inventory needs the VS -> profile linkage to build rows).
    """
    vs = _filter_by_partition(
        client.get_all(VIRTUAL_PATH, params={"expandSubcollections": "true"}), partitions
    )
    _log.info("Discovered %d virtual server(s).", len(vs))
    return vs


def index_certs_by_path(certs: List[Dict]) -> Dict[str, Dict]:
    """fullPath -> cert dict, for O(1) lookup from a profile's certKeyChain."""
    return {c.get("fullPath", c.get("name", "")): c for c in certs}


def index_keys_by_path(keys: List[Dict]) -> Dict[str, Dict]:
    """fullPath -> key dict, for O(1) lookup from a profile's certKeyChain."""
    return {k.get("fullPath", k.get("name", "")): k for k in keys}


def _lookup_by_path_with_suffix_fallback(index: Dict[str, Dict], ref: str, suffix: str) -> Optional[Dict]:
    if not ref:
        return None
    candidates = [ref, ref.lstrip("/")]
    if ref.endswith(suffix):
        candidates.append(ref[: -len(suffix)])
    else:
        candidates.append(ref + suffix)
    for candidate in candidates:
        if candidate in index:
            return index[candidate]
    return None


def lookup_cert(cert_index: Dict[str, Dict], cert_ref: str) -> Optional[Dict]:
    """
    Resolve a certKeyChain entry's `cert` reference (e.g. "/Common/my-cert")
    against the `sys/crypto/cert` index. On a live 17.5.1.5 device this
    reference matches the cert object's fullPath exactly (no suffix), but
    the ".crt" form is tried too in case some workflow/version differs.
    """
    return _lookup_by_path_with_suffix_fallback(cert_index, cert_ref, ".crt")


def lookup_key(key_index: Dict[str, Dict], key_ref: str) -> Optional[Dict]:
    """Resolve a certKeyChain entry's `key` reference against the `sys/crypto/key` index."""
    return _lookup_by_path_with_suffix_fallback(key_index, key_ref, ".key")


def compose_cert_subject(cert_obj: Optional[Dict]) -> str:
    """
    Build a human-readable Subject DN from a sys/crypto/cert object's
    discrete fields. This endpoint does not return a single composed
    "subject" string — it returns commonName/organization/ou/state/
    country/emailAddress as separate top-level fields — so this composes
    the conventional "CN=..., O=..., ..." form from whichever of those are
    present.
    """
    if not cert_obj:
        return _UNKNOWN
    parts = []
    for label, key in (("CN", "commonName"), ("O", "organization"), ("OU", "ou"),
                       ("ST", "state"), ("C", "country"), ("emailAddress", "emailAddress")):
        value = cert_obj.get(key)
        if value:
            parts.append(f"{label}={value}")
    if parts:
        return ", ".join(parts)
    # Fallback for other cert object shapes that do carry a composed subject.
    return cert_obj.get("subject") or _UNKNOWN


def extract_cert_san(cert_obj: Optional[Dict]) -> str:
    if not cert_obj:
        return _UNKNOWN
    san_raw = (
        cert_obj.get("subjectAlternativeName")
        or cert_obj.get("sanList")
        or cert_obj.get("san")
        or cert_obj.get("alternateNames")
    )
    if isinstance(san_raw, list):
        return ", ".join(str(s) for s in san_raw) if san_raw else "None reported"
    if isinstance(san_raw, str) and san_raw.strip():
        return san_raw.strip()
    return "None reported"


def index_cipher_groups_by_path(groups: List[Dict]) -> Dict[str, Dict]:
    return {g.get("fullPath", g.get("name", "")): g for g in groups}


def index_cipher_rules_by_path(rules: List[Dict]) -> Dict[str, Dict]:
    return {r.get("fullPath", r.get("name", "")): r for r in rules}


def index_profiles_by_path(profiles: List[Dict]) -> Dict[str, Dict]:
    """fullPath -> profile dict, for matching a VS's profilesReference entries."""
    return {p.get("fullPath", p.get("name", "")): p for p in profiles}


def vs_profile_full_path(profile_ref: Dict, default_partition: str = "Common") -> str:
    """
    Normalize a single entry from a virtual server's profilesReference.items
    to a fullPath string, for lookup against a client/server-ssl profile
    index. TMOS sometimes omits fullPath on subcollection entries and only
    provides name (+ partition).
    """
    full_path = str(profile_ref.get("fullPath") or "").strip()
    if full_path:
        return full_path
    name = str(profile_ref.get("name") or "").strip()
    partition = str(profile_ref.get("partition") or default_partition).strip() or default_partition
    return f"/{partition}/{name}" if name else ""


def vs_ssl_profile_refs(vs: Dict) -> tuple:
    """
    Split a virtual server's attached profiles into (client_ssl_refs,
    server_ssl_refs) based on the profilesReference subcollection's
    `context` field — TMOS always tags SSL profile attachments
    "clientside" or "serverside" (non-SSL profiles like tcp/http are
    typically "all"), so context alone reliably separates the two without
    needing to guess from the profile name.
    """
    items = ((vs.get("profilesReference") or {}).get("items", [])) or []
    client_refs = [p for p in items if str(p.get("context", "")).lower() == "clientside"]
    server_refs = [p for p in items if str(p.get("context", "")).lower() == "serverside"]
    return client_refs, server_refs


def profiles_using_cert(vs_list: List[Dict], profile_full_path: str) -> List[str]:
    """
    Return the fullPaths of virtual servers whose client-ssl/server-ssl
    profile references include profile_full_path.
    """
    attached: List[str] = []
    target = profile_full_path.lstrip("/")
    for vs in vs_list:
        client_refs, server_refs = vs_ssl_profile_refs(vs)
        vs_partition = str(vs.get("partition") or "Common")
        for p in client_refs + server_refs:
            p_full = vs_profile_full_path(p, default_partition=vs_partition).lstrip("/")
            if p_full == target:
                attached.append(vs.get("fullPath", vs.get("name", "unknown")))
                break
    return attached


@dataclass
class CryptoDiscoveryBundle:
    """
    Everything one full audit run needs, fetched once. Scoring
    (pqc_auditor) and the SSL endpoint inventory table (ssl_endpoint_inventory)
    both consume this instead of issuing their own duplicate GETs.
    """
    client_ssl_profiles: List[Dict] = field(default_factory=list)
    server_ssl_profiles: List[Dict] = field(default_factory=list)
    certs: List[Dict] = field(default_factory=list)
    keys: List[Dict] = field(default_factory=list)
    cipher_groups: List[Dict] = field(default_factory=list)
    cipher_rules: List[Dict] = field(default_factory=list)
    virtual_servers: List[Dict] = field(default_factory=list)
    virtual_servers_evaluated: bool = True

    cert_index: Dict[str, Dict] = field(default_factory=dict)
    key_index: Dict[str, Dict] = field(default_factory=dict)
    cipher_group_index: Dict[str, Dict] = field(default_factory=dict)
    cipher_rule_index: Dict[str, Dict] = field(default_factory=dict)
    client_ssl_index: Dict[str, Dict] = field(default_factory=dict)
    server_ssl_index: Dict[str, Dict] = field(default_factory=dict)

    # Partition coverage bookkeeping (see module docstring).
    partitions_available: List[str] = field(default_factory=list)   # from /mgmt/tm/auth/partition; [] = could not enumerate
    partitions_scanned: List[str] = field(default_factory=list)     # effective scope for this run
    partitions_without_ssl_objects: List[str] = field(default_factory=list)  # informational, not necessarily an error


def discover_all(
    client: BigIPClient,
    evaluate_virtual_servers: bool = True,
    partitions: Optional[Iterable[str]] = None,
) -> CryptoDiscoveryBundle:
    """
    Single read-only discovery pass feeding both scoring and reporting.

    `partitions`, if given, restricts the run to that allowlist (mirrors
    the sibling WAF tool's `--partitions` semantics); omit it to cover
    every partition the account can see. Either way, `/mgmt/tm/auth/partition`
    is enumerated so the report can state exactly what was scanned and flag
    any partition that came back with zero SSL-related objects.
    """
    partition_filter = {str(p).strip() for p in (partitions or []) if str(p).strip()} or None
    available = discover_partitions(client)

    client_profiles = discover_client_ssl_profiles(client, partition_filter)
    server_profiles = discover_server_ssl_profiles(client, partition_filter)
    certs = discover_crypto_certs(client, partition_filter)
    keys = discover_crypto_keys(client, partition_filter)
    cipher_groups = discover_cipher_groups(client, partition_filter)
    cipher_rules = discover_cipher_rules(client, partition_filter)
    vs_list = discover_virtual_servers(client, partition_filter) if evaluate_virtual_servers else []

    observed = {
        _partition_of(item)
        for collection in (client_profiles, server_profiles, certs, vs_list)
        for item in collection
    }
    scanned = sorted(partition_filter) if partition_filter else (available or sorted(observed))
    without_ssl_objects = [p for p in scanned if p not in observed]
    if without_ssl_objects:
        _log.warning(
            "%d partition(s) had no client-ssl/server-ssl/cert/virtual-server objects "
            "in this run: %s. If SSL configuration is expected there, verify the "
            "authenticated account's Partition Access includes it.",
            len(without_ssl_objects), ", ".join(without_ssl_objects),
        )

    return CryptoDiscoveryBundle(
        client_ssl_profiles=client_profiles,
        server_ssl_profiles=server_profiles,
        certs=certs,
        keys=keys,
        cipher_groups=cipher_groups,
        cipher_rules=cipher_rules,
        virtual_servers=vs_list,
        virtual_servers_evaluated=evaluate_virtual_servers,
        cert_index=index_certs_by_path(certs),
        key_index=index_keys_by_path(keys),
        cipher_group_index=index_cipher_groups_by_path(cipher_groups),
        cipher_rule_index=index_cipher_rules_by_path(cipher_rules),
        client_ssl_index=index_profiles_by_path(client_profiles),
        server_ssl_index=index_profiles_by_path(server_profiles),
        partitions_available=available,
        partitions_scanned=scanned,
        partitions_without_ssl_objects=without_ssl_objects,
    )
