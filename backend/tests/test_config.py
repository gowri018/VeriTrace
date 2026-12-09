import pytest

from app.core.config import ConfigurationError, Settings

GOOD_SECRET = "s" * 48


def _prod(**overrides):
    base = dict(
        environment="production",
        database_url="postgresql://u:p@db/veritrace",
        jwt_secret=GOOD_SECRET,
        cors_origins="https://app.example.org",
    )
    base.update(overrides)
    return Settings(_env_file=None, **base)


def test_production_valid_config_ok():
    s = _prod()
    assert s.is_production
    assert s.cors_origins_list == ["https://app.example.org"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"jwt_secret": None},
        {"jwt_secret": "short"},
        {"jwt_secret": "change-this-in-production-please"},
        {"database_url": None},
        {"cors_origins": None},
        {"cors_origins": "*"},
        {"cors_origins": "https://a.example.org,*"},
    ],
)
def test_production_rejects_unsafe_config(overrides):
    with pytest.raises(ConfigurationError):
        _prod(**overrides)


def test_development_uses_random_ephemeral_secret_not_static_default():
    a = Settings(_env_file=None, environment="development", jwt_secret=None)
    b = Settings(_env_file=None, environment="development", jwt_secret=None)
    assert a.jwt_secret and b.jwt_secret and a.jwt_secret != b.jwt_secret
    assert len(a.jwt_secret) >= 32


def test_invalid_log_level_and_algorithm_rejected():
    with pytest.raises(ConfigurationError):
        Settings(_env_file=None, environment="development", log_level="LOUD")
    with pytest.raises(ConfigurationError):
        Settings(_env_file=None, environment="development", jwt_algorithm="none")
