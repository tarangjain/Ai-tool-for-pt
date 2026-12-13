"""Tests for the capability resolver + community fallback map."""

from vajra.vault.capability import (
    Capability,
    missing_keys_report,
    resolve,
    resolve_all,
)
from vajra.vault.store import InMemoryBackend, SecretStore


def make_store(**secrets) -> SecretStore:
    store = SecretStore(backend=InMemoryBackend())
    for k, v in secrets.items():
        store.set(k, v)
    return store


def test_dast_falls_back_to_zap_without_burp_keys():
    store = make_store()
    r = resolve(Capability.DAST, store)
    assert r.chosen.name == "zap"
    assert r.fell_back is True
    assert "community" in r.reason


def test_dast_uses_burp_when_keyed():
    store = make_store(burp_api_url="http://127.0.0.1:1337", burp_api_key="secret")
    r = resolve(Capability.DAST, store)
    assert r.chosen.name == "burp-pro"
    assert r.fell_back is False


def test_dast_partial_burp_keys_still_falls_back():
    # Only one of the two required Burp keys present -> not usable.
    store = make_store(burp_api_url="http://127.0.0.1:1337")
    assert resolve(Capability.DAST, store).chosen.name == "zap"


def test_network_vuln_falls_back_to_nuclei():
    assert resolve(Capability.NETWORK_VULN, make_store()).chosen.name == "nuclei"


def test_network_vuln_uses_nessus_when_keyed():
    store = make_store(
        nessus_url="https://nessus.local",
        nessus_access_key="a",
        nessus_secret_key="b",
    )
    assert resolve(Capability.NETWORK_VULN, store).chosen.name == "nessus"


def test_exploitation_falls_back_to_framework():
    assert resolve(Capability.EXPLOITATION, make_store()).chosen.name == "metasploit-framework"


def test_osint_always_available_with_enhancements():
    store = make_store(shodan_api_key="x", virustotal_api_key="y")
    r = resolve(Capability.OSINT, store)
    assert r.chosen.name == "spiderfoot"
    assert set(r.active_enhancements) == {"shodan_api_key", "virustotal_api_key"}


def test_disallow_community_leaves_capability_unresolved():
    r = resolve(Capability.DAST, make_store(), allow_community=False)
    assert r.chosen is None


def test_resolve_all_covers_every_capability():
    resolutions = resolve_all(make_store())
    assert set(resolutions) == set(Capability)
    # With no keys, everything resolves to its community option.
    assert all(res.chosen.is_community for res in resolutions.values())


def test_missing_keys_report_lists_unconfigured_pro_tools():
    report = missing_keys_report(make_store())
    assert "burp-pro" in report
    assert set(report["burp-pro"]) == {"burp_api_url", "burp_api_key"}
    assert "nessus" in report


def test_missing_keys_report_clears_when_configured():
    store = make_store(burp_api_url="u", burp_api_key="k")
    report = missing_keys_report(store)
    assert "burp-pro" not in report
