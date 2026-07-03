"""
Read-only discovery of TLS/crypto configuration objects from a BIG-IP device
via iControl REST.

Everything here is a thin GET wrapper — no exports, no config changes.
Field availability varies across TMOS versions; every accessor treats
missing/renamed fields as "unknown" rather than raising, and callers should
be prepared for absent data (see README "Known limitations").
"""
from dataclasses import dataclass, field
from typing import Dict, List

from .bigip_client import BigIPClient
from .utils import get_logger

_log = get_logger("crypto_inventory")

CLIENT_SSL_PATH = "/mgmt/tm/ltm/profile/client-ssl"
SERVER_SSL_PATH = "/mgmt/tm/ltm/profile/server-ssl"
CIPHER_RULE_PATH = "/mgmt/tm/ltm/cipher/rule"
CIPHER_GROUP_PATH = "/mgmt/tm/ltm/cipher/group"
SSL_CERT_PATH = "/mgmt/tm/sys/file/ssl-cert"
VIRTUAL_PATH = "/mgmt/tm/ltm/virtual"


def discover_client_ssl_profiles(client: BigIPClient) -> List[Dict]:
    """All client-ssl (termination) profiles, every partition."""
    profiles = client.get_all(CLIENT_SSL_PATH)
    _log.info("Discovered %d client-ssl profile(s).", len(profiles))
    return profiles


def discover_server_ssl_profiles(client: BigIPClient) -> List[Dict]:
    """All server-ssl (re-encryption to backend) profiles, every partition."""
    profiles = client.get_all(SERVER_SSL_PATH)
    _log.info("Discovered %d server-ssl profile(s).", len(profiles))
    return profiles


def discover_cipher_rules(client: BigIPClient) -> List[Dict]:
    """Modern (TMOS 13+) cipher rule objects, referenced by cipher groups."""
    rules = client.get_all(CIPHER_RULE_PATH)
    _log.info("Discovered %d cipher rule(s).", len(rules))
    return rules


def discover_cipher_groups(client: BigIPClient) -> List[Dict]:
    """Cipher group objects; profiles reference these via cipherGroup."""
    groups = client.get_all(CIPHER_GROUP_PATH)
    _log.info("Discovered %d cipher group(s).", len(groups))
    return groups


def discover_ssl_certs(client: BigIPClient) -> List[Dict]:
    """
    SSL certificate metadata (subject, issuer, expiration, and — on TMOS
    versions that expose them — keySize/signatureAlgorithm/keyType/SAN).

    This endpoint returns metadata only, not the PEM body: parsing the
    actual public key for a fully reliable size/algorithm read would
    require exporting the cert, which this tool intentionally does not do
    (GET-only guarantee). Where TMOS omits a field the scorer/report marks
    that finding "unknown" rather than guessing.
    """
    certs = client.get_all(SSL_CERT_PATH)
    _log.info("Discovered %d SSL certificate object(s).", len(certs))
    return certs


def discover_virtual_servers(client: BigIPClient) -> List[Dict]:
    """
    Virtual servers, expanded with their profile references, so profiles
    can be cross-referenced to the traffic paths that use them (an
    unattached client-ssl profile is lower-priority to remediate, and the
    SSL endpoint inventory needs the VS -> profile linkage to build rows).
    """
    vs = client.get_all(VIRTUAL_PATH, params={"expandSubcollections": "true"})
    _log.info("Discovered %d virtual server(s).", len(vs))
    return vs


def index_certs_by_path(certs: List[Dict]) -> Dict[str, Dict]:
    """fullPath -> cert dict, for O(1) lookup from a profile's certKeyChain."""
    return {c.get("fullPath", c.get("name", "")): c for c in certs}


def index_cipher_groups_by_path(groups: List[Dict]) -> Dict[str, Dict]:
    return {g.get("fullPath", g.get("name", "")): g for g in groups}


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
    cipher_groups: List[Dict] = field(default_factory=list)
    virtual_servers: List[Dict] = field(default_factory=list)
    virtual_servers_evaluated: bool = True

    cert_index: Dict[str, Dict] = field(default_factory=dict)
    cipher_group_index: Dict[str, Dict] = field(default_factory=dict)
    client_ssl_index: Dict[str, Dict] = field(default_factory=dict)
    server_ssl_index: Dict[str, Dict] = field(default_factory=dict)


def discover_all(client: BigIPClient, evaluate_virtual_servers: bool = True) -> CryptoDiscoveryBundle:
    """Single read-only discovery pass feeding both scoring and reporting."""
    client_profiles = discover_client_ssl_profiles(client)
    server_profiles = discover_server_ssl_profiles(client)
    certs = discover_ssl_certs(client)
    cipher_groups = discover_cipher_groups(client)
    vs_list = discover_virtual_servers(client) if evaluate_virtual_servers else []

    return CryptoDiscoveryBundle(
        client_ssl_profiles=client_profiles,
        server_ssl_profiles=server_profiles,
        certs=certs,
        cipher_groups=cipher_groups,
        virtual_servers=vs_list,
        virtual_servers_evaluated=evaluate_virtual_servers,
        cert_index=index_certs_by_path(certs),
        cipher_group_index=index_cipher_groups_by_path(cipher_groups),
        client_ssl_index=index_profiles_by_path(client_profiles),
        server_ssl_index=index_profiles_by_path(server_profiles),
    )
