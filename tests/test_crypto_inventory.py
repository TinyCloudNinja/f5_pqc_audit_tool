from src.crypto_inventory import (
    CLIENT_SSL_PATH,
    CRYPTO_CERT_PATH,
    CRYPTO_KEY_PATH,
    PARTITION_PATH,
    SERVER_SSL_PATH,
    VIRTUAL_PATH,
    _partition_of,
    discover_all,
    discover_client_ssl_profiles,
    discover_partitions,
)


class FakeClient:
    """
    Duck-typed stand-in for BigIPClient.get_all(). Returns the full,
    unfiltered canned collection for a path regardless of params — this
    mirrors the documented assumption (see crypto_inventory module
    docstring) that TMOS collection GETs already span every partition the
    account can see, so discover_* must do its own client-side filtering
    rather than relying on the request to have scoped it server-side.
    """

    def __init__(self, data: dict, raise_on=None):
        self._data = data
        self._raise_on = raise_on or set()

    def get_all(self, path, params=None):
        if path in self._raise_on:
            raise RuntimeError(f"simulated failure for {path}")
        return self._data.get(path, [])


_PARTITIONS_PAYLOAD = [{"name": "Common"}, {"name": "AppA"}, {"name": "AppB"}]

_CLIENT_SSL = [
    {"name": "common-clientssl", "partition": "Common", "fullPath": "/Common/common-clientssl"},
    {"name": "appa-clientssl", "partition": "AppA", "fullPath": "/AppA/appa-clientssl"},
]
_SERVER_SSL = [
    {"name": "appa-serverssl", "partition": "AppA", "fullPath": "/AppA/appa-serverssl"},
]
# sys/crypto/cert objects have no top-level "partition" field — the
# partition has to be parsed out of fullPath/name instead (see _partition_of).
_CERTS = [
    {"name": "/Common/common-cert", "fullPath": "/Common/common-cert"},
]
_KEYS = [
    {"name": "/Common/common-cert", "fullPath": "/Common/common-cert", "keySize": "2048", "keyType": "rsa-private"},
]
_VIRTUALS = [
    {"name": "appa-vs", "partition": "AppA", "fullPath": "/AppA/appa-vs", "destination": "/AppA/10.2.2.2:443",
     "profilesReference": {"items": []}},
]


def _fake_client():
    return FakeClient({
        PARTITION_PATH: _PARTITIONS_PAYLOAD,
        CLIENT_SSL_PATH: _CLIENT_SSL,
        SERVER_SSL_PATH: _SERVER_SSL,
        CRYPTO_CERT_PATH: _CERTS,
        CRYPTO_KEY_PATH: _KEYS,
        VIRTUAL_PATH: _VIRTUALS,
    })


# ── Partition derivation (sys/crypto/cert has no "partition" field) ────────────

def test_partition_of_uses_explicit_field_when_present():
    assert _partition_of({"partition": "AppA", "fullPath": "/Common/x"}) == "AppA"


def test_partition_of_falls_back_to_full_path_when_absent():
    assert _partition_of({"fullPath": "/AppA/my-cert"}) == "AppA"


def test_partition_of_falls_back_to_name_when_no_full_path():
    assert _partition_of({"name": "/AppA/my-cert"}) == "AppA"


def test_partition_of_defaults_to_common_when_unparseable():
    assert _partition_of({}) == "Common"


# ── Partition discovery ────────────────────────────────────────────────────────

def test_discover_partitions_lists_all_partition_names():
    assert discover_partitions(_fake_client()) == ["AppA", "AppB", "Common"]


def test_discover_partitions_returns_empty_on_error_not_raise():
    client = FakeClient({}, raise_on={PARTITION_PATH})
    assert discover_partitions(client) == []


def test_discover_partitions_real_auth_partition_payload():
    # Exact response captured from a live BIG-IP 17.5.1.5 GET against
    # /mgmt/tm/auth/partition (not /mgmt/tm/sys/partition, as originally
    # assumed). Note fullPath here is the bare name with no leading slash
    # ("AWS", "Common") — discover_partitions reads `name`, not fullPath,
    # so this shape doesn't need special handling, but it's worth locking
    # in as a regression fixture.
    real_payload = [
        {
            "kind": "tm:auth:partition:partitionstate", "name": "AWS", "fullPath": "AWS",
            "generation": 1, "selfLink": "https://localhost/mgmt/tm/auth/partition/AWS?ver=17.5.1.5",
            "defaultRouteDomain": 0,
        },
        {
            "kind": "tm:auth:partition:partitionstate", "name": "Common", "fullPath": "Common",
            "generation": 0, "selfLink": "https://localhost/mgmt/tm/auth/partition/Common?ver=17.5.1.5",
            "defaultRouteDomain": 0, "description": "Repository for system objects and shared objects.",
        },
    ]
    client = FakeClient({PARTITION_PATH: real_payload})
    assert discover_partitions(client) == ["AWS", "Common"]


# ── Client-side partition filtering ─────────────────────────────────────────────

def test_discover_client_ssl_profiles_unfiltered_returns_all_partitions():
    profiles = discover_client_ssl_profiles(_fake_client())
    partitions = {p["partition"] for p in profiles}
    assert partitions == {"Common", "AppA"}


def test_discover_client_ssl_profiles_filtered_to_one_partition():
    profiles = discover_client_ssl_profiles(_fake_client(), partitions={"AppA"})
    assert len(profiles) == 1
    assert profiles[0]["partition"] == "AppA"


# ── Full discovery + coverage cross-check ───────────────────────────────────────

def test_discover_all_covers_non_common_partitions():
    bundle = discover_all(_fake_client())

    assert {p["partition"] for p in bundle.client_ssl_profiles} == {"Common", "AppA"}
    assert {p["partition"] for p in bundle.server_ssl_profiles} == {"AppA"}
    assert bundle.virtual_servers[0]["partition"] == "AppA"


def test_discover_all_flags_partitions_with_no_ssl_objects():
    # AppB exists (per _PARTITIONS_PAYLOAD) but has no client-ssl/server-ssl/
    # cert/virtual-server objects in any of the canned collections above.
    bundle = discover_all(_fake_client())
    assert "AppB" in bundle.partitions_without_ssl_objects
    assert "AppA" not in bundle.partitions_without_ssl_objects
    assert "Common" not in bundle.partitions_without_ssl_objects


def test_discover_all_respects_partition_allowlist():
    bundle = discover_all(_fake_client(), partitions=["AppA"])
    assert bundle.partitions_scanned == ["AppA"]
    assert all(p["partition"] == "AppA" for p in bundle.client_ssl_profiles)
    assert not any(p["partition"] == "Common" for p in bundle.client_ssl_profiles)
