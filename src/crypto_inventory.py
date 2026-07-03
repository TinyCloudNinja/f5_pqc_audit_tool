"""
Read-only discovery of TLS/crypto configuration objects from a BIG-IP device
via iControl REST.

Everything here is a thin GET wrapper — no exports, no config changes.
Field availability varies across TMOS versions; every accessor treats
missing/renamed fields as "unknown" rather than raising, and callers should
be prepared for absent data (see README "Known limitations").
"""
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
    versions that expose them — keySize/signatureAlgorithm/keyType).

    This endpoint returns metadata only, not the PEM body: parsing the
    actual public key for a fully reliable size/algorithm read would
    require exporting the cert, which this tool intentionally does not do
    (GET-only guarantee). Where TMOS omits keySize/signatureAlgorithm the
    scorer marks that cert's key-strength/signature findings as
    "unknown" rather than guessing.
    """
    certs = client.get_all(SSL_CERT_PATH)
    _log.info("Discovered %d SSL certificate object(s).", len(certs))
    return certs


def discover_virtual_servers(client: BigIPClient) -> List[Dict]:
    """
    Virtual servers, expanded with their profile references, so profiles
    can be cross-referenced to the traffic paths that use them (an
    unattached client-ssl profile is lower-priority to remediate).
    """
    vs = client.get_all(VIRTUAL_PATH, params={"expandSubcollections": "true"})
    _log.info("Discovered %d virtual server(s).", len(vs))
    return vs


def index_certs_by_path(certs: List[Dict]) -> Dict[str, Dict]:
    """fullPath -> cert dict, for O(1) lookup from a profile's certKeyChain."""
    return {c.get("fullPath", c.get("name", "")): c for c in certs}


def index_cipher_groups_by_path(groups: List[Dict]) -> Dict[str, Dict]:
    return {g.get("fullPath", g.get("name", "")): g for g in groups}


def profiles_using_cert(vs_list: List[Dict], profile_full_path: str) -> List[str]:
    """
    Return the fullPaths of virtual servers whose clientSsl/serverSsl
    profile references include profile_full_path.

    Handles both the common `profiles.items[].name` shape returned by
    expandSubcollections and the simpler `profilesReference` shape.
    """
    attached: List[str] = []
    target = profile_full_path.lstrip("/")
    for vs in vs_list:
        profiles_coll = vs.get("profiles", {})
        items = profiles_coll.get("items", []) if isinstance(profiles_coll, dict) else []
        for p in items:
            p_full = (p.get("fullPath") or p.get("name", "")).lstrip("/")
            if p_full == target:
                attached.append(vs.get("fullPath", vs.get("name", "unknown")))
                break
    return attached
