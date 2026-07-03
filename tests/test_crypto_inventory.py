from src.crypto_inventory import (
    CLIENT_SSL_PATH,
    PARTITION_PATH,
    SERVER_SSL_PATH,
    SSL_CERT_PATH,
    VIRTUAL_PATH,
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
_CERTS = [
    {"name": "common.crt", "partition": "Common", "fullPath": "/Common/common.crt"},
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
        SSL_CERT_PATH: _CERTS,
        VIRTUAL_PATH: _VIRTUALS,
    })


# ── Partition discovery ────────────────────────────────────────────────────────

def test_discover_partitions_lists_all_partition_names():
    assert discover_partitions(_fake_client()) == ["AppA", "AppB", "Common"]


def test_discover_partitions_returns_empty_on_error_not_raise():
    client = FakeClient({}, raise_on={PARTITION_PATH})
    assert discover_partitions(client) == []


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
