import jwt as pyjwt

from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
import pytest


def test_password_hash_roundtrip_and_no_plaintext():
    hashed = hash_password("a-long-enough-password")
    assert "a-long-enough-password" not in hashed
    assert verify_password("a-long-enough-password", hashed)
    assert not verify_password("another-long-password", hashed)


def test_long_passwords_are_not_truncated_at_72_bytes():
    base = "x" * 80
    hashed = hash_password(base + "A")
    assert verify_password(base + "A", hashed)
    assert not verify_password(base + "B", hashed)


def test_verify_password_handles_garbage_hash():
    assert verify_password("whatever", "not-a-bcrypt-hash") is False


@pytest.mark.parametrize("pw", ["short", " " * 20, " leading-space-pw", "x" * 200])
def test_weak_passwords_rejected(pw):
    with pytest.raises(ValueError):
        validate_password_strength(pw)


def test_token_roundtrip_and_claims():
    token = create_access_token("user-123")
    assert decode_access_token(token) == "user-123"
    s = get_settings()
    payload = pyjwt.decode(token, s.jwt_secret, algorithms=[s.jwt_algorithm])
    assert {"sub", "iat", "exp"} <= payload.keys()


def test_expired_token_rejected():
    assert decode_access_token(create_access_token("u", expires_minutes=-5)) is None


def test_wrong_secret_and_alg_none_rejected():
    forged = pyjwt.encode({"sub": "u", "iat": 1, "exp": 4102444800, "typ": "access"}, "y" * 48, algorithm="HS256")
    assert decode_access_token(forged) is None
    unsigned = pyjwt.encode({"sub": "u", "iat": 1, "exp": 4102444800, "typ": "access"}, None, algorithm="none")
    assert decode_access_token(unsigned) is None


def test_token_missing_required_claims_rejected():
    s = get_settings()
    no_exp = pyjwt.encode({"sub": "u", "iat": 1, "typ": "access"}, s.jwt_secret, algorithm=s.jwt_algorithm)
    assert decode_access_token(no_exp) is None
    wrong_type = pyjwt.encode(
        {"sub": "u", "iat": 1, "exp": 4102444800, "typ": "refresh"}, s.jwt_secret, algorithm=s.jwt_algorithm
    )
    assert decode_access_token(wrong_type) is None
