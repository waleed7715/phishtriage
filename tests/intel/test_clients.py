"""open_clients builds exactly the configured sources (no network calls are made)."""

from phishtriage.config import Settings
from phishtriage.intel.clients import open_clients

DB = "postgresql+psycopg://u:p@127.0.0.1:5432/x"


def _settings(**keys: str) -> Settings:
    return Settings(_env_file=None, database_url=DB, **keys)  # type: ignore[call-arg, arg-type]


async def test_without_keys_only_rdap() -> None:
    async with open_clients(_settings(), None) as clients:
        assert [c.source for c in clients] == ["rdap"]


async def test_abusech_key_adds_three_sources() -> None:
    async with open_clients(_settings(abusech_auth_key="k"), None) as clients:
        assert [c.source for c in clients] == ["rdap", "urlhaus", "threatfox", "malwarebazaar"]


async def test_virustotal_needs_both_opt_in_and_a_key() -> None:
    async with open_clients(_settings(virustotal_api_key="v"), None) as clients:
        assert "virustotal" not in [c.source for c in clients]  # not opted in
    async with open_clients(_settings(), None, include_virustotal=True) as clients:
        assert "virustotal" not in [c.source for c in clients]  # no key
    async with open_clients(
        _settings(virustotal_api_key="v"), None, include_virustotal=True
    ) as clients:
        assert clients[-1].source == "virustotal"
