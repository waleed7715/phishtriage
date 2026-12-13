"""Tests for phishtriage.config."""

import pytest
from pydantic import ValidationError

from phishtriage.config import Settings

URL = "postgresql+psycopg://user:s3cret-pw@db.local:5432/app"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("DATABASE_URL", "TEST_DATABASE_URL", "ABUSECH_AUTH_KEY", "VIRUSTOTAL_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def _settings() -> Settings:
    return Settings(_env_file=None)  # type: ignore[call-arg]  # ignore the real .env


def test_reads_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", URL)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-key-123")
    s = _settings()
    assert s.database_url.get_secret_value() == URL
    assert s.virustotal_api_key is not None
    assert s.virustotal_api_key.get_secret_value() == "vt-key-123"
    assert s.abusech_auth_key is None
    assert s.test_database_url is None


def test_secrets_never_appear_in_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", URL)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-key-456")
    s = _settings()
    for text in (repr(s), str(s), str(s.model_dump())):
        assert "s3cret-pw" not in text
        assert "abuse-key-456" not in text


def test_database_url_is_required() -> None:
    with pytest.raises(ValidationError, match="database_url"):
        _settings()
