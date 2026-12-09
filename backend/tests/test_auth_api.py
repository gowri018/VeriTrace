import uuid

import pytest
import jwt as pyjwt

from app.core.config import get_settings
from app.core.security import create_access_token
from tests.conftest import PASSWORD


def test_health_is_public(client):
    assert client.get("/health").status_code == 200


def test_login_and_me(client, make_user):
    user = make_user()
    resp = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 30 * 60

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == user.email and me.json()["role"] == "analyst"
    assert "hashed_password" not in me.json()


def test_login_is_case_insensitive_on_email(client, make_user):
    user = make_user()
    resp = client.post("/api/auth/login", json={"email": user.email.upper(), "password": PASSWORD})
    assert resp.status_code == 200


def test_login_failures_are_indistinguishable(client, make_user):
    user = make_user()
    wrong_pw = client.post("/api/auth/login", json={"email": user.email, "password": "wrong-password-123"})
    unknown = client.post("/api/auth/login", json={"email": f"nobody-{uuid.uuid4().hex}@example.com", "password": PASSWORD})
    assert wrong_pw.status_code == unknown.status_code == 401
    # request_id is a per-request correlation id and legitimately differs; everything else must match.
    strip = lambda r: {k: v for k, v in r.json().items() if k != "request_id"}
    assert strip(wrong_pw) == strip(unknown)
    assert wrong_pw.json()["request_id"] != unknown.json()["request_id"]


def test_invalid_email_rejected_by_validation(client):
    resp = client.post("/api/auth/login", json={"email": "not-an-email", "password": "x"})
    assert resp.status_code == 422


def test_inactive_user_cannot_login_or_use_existing_token(client, make_user, login):
    user = make_user()
    headers = login(user.email)
    from app.database import SessionLocal
    from app.models.user import User

    db = SessionLocal()
    db.get(User, user.id).is_active = False
    db.commit()
    db.close()

    assert client.get("/api/auth/me", headers=headers).status_code == 401
    assert client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD}).status_code == 401


PROTECTED = [
    ("get", "/api/auth/me"),
    ("get", "/api/investigations"),
    ("post", "/api/investigations"),
    ("get", "/api/investigations/some-id"),
    ("get", "/api/investigations/some-id/events"),
    ("get", "/api/investigations/some-id/events/e1"),
    ("get", "/api/investigations/some-id/timeline"),
    ("get", "/api/investigations/some-id/graph"),
    ("get", "/api/investigations/some-id/evidence"),
    ("post", "/api/investigations/some-id/evidence/upload"),
    ("get", "/api/evidence/some-id"),
    ("get", "/api/dashboard/summary"),
    ("post", "/api/auth/users"),
]


@pytest.mark.parametrize("method,path", PROTECTED)
def test_protected_endpoints_reject_missing_token(client, method, path):
    assert getattr(client, method)(path).status_code == 401


@pytest.mark.parametrize("method,path", PROTECTED)
def test_protected_endpoints_reject_garbage_token(client, method, path):
    resp = getattr(client, method)(path, headers={"Authorization": "Bearer not.a.jwt"})
    assert resp.status_code == 401


def test_expired_forged_and_orphan_tokens_rejected(client, make_user):
    user = make_user()
    s = get_settings()
    expired = create_access_token(user.id, expires_minutes=-1)
    forged = pyjwt.encode({"sub": user.id, "iat": 1, "exp": 4102444800, "typ": "access"}, "z" * 48, algorithm="HS256")
    orphan = create_access_token(str(uuid.uuid4()))  # valid signature, no such user
    email_as_sub = create_access_token(user.email)  # old-style subject must not authenticate
    for token in (expired, forged, orphan, email_as_sub):
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert s.jwt_secret  # sanity


def test_admin_can_create_users_analyst_cannot(client, make_user, login):
    admin, analyst = make_user("admin"), make_user("analyst")
    new = {"email": f"new-{uuid.uuid4().hex[:8]}@example.com", "full_name": "New Person", "password": PASSWORD}

    assert client.post("/api/auth/users", json=new, headers=login(analyst.email)).status_code == 403

    created = client.post("/api/auth/users", json=new, headers=login(admin.email))
    assert created.status_code == 201 and created.json()["role"] == "analyst"

    assert client.post("/api/auth/users", json=new, headers=login(admin.email)).status_code == 409
    weak = {**new, "email": f"weak-{uuid.uuid4().hex[:8]}@example.com", "password": "short"}
    assert client.post("/api/auth/users", json=weak, headers=login(admin.email)).status_code == 422
    bad_email = {**new, "email": "nope"}
    assert client.post("/api/auth/users", json=bad_email, headers=login(admin.email)).status_code == 422
