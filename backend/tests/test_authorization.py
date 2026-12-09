"""Server-side isolation between users: nobody can read or write another user's case data."""
import io

import pytest

from tests.conftest import SAMPLE_CSV


@pytest.fixture()
def two_users(client, make_user, login):
    a, b = make_user(), make_user()
    return login(a.email), login(b.email), login(make_user("admin").email)


def _create_case_with_evidence(client, headers, case_id=None):
    payload = {"case_name": "Case A", "host": "HOST-A"}
    if case_id:
        payload["case_id"] = case_id
    inv = client.post("/api/investigations", json=payload, headers=headers)
    assert inv.status_code == 201, inv.text
    inv_id = inv.json()["id"]
    up = client.post(
        f"/api/investigations/{inv_id}/evidence/upload",
        files={"file": ("events.csv", io.BytesIO(SAMPLE_CSV), "text/csv")},
        headers=headers,
    )
    assert up.status_code == 200, up.text
    assert up.json()["events_created"] == 2
    return inv_id, up.json()["evidence_file"]["id"]


def test_owner_can_use_full_pipeline(client, two_users):
    a, _, _ = two_users
    inv_id, evidence_id = _create_case_with_evidence(client, a)

    events = client.get(f"/api/investigations/{inv_id}/events", headers=a).json()
    assert len(events) == 2
    detail = client.get(f"/api/investigations/{inv_id}/events/{events[0]['id']}", headers=a)
    assert detail.status_code == 200 and detail.json()["raw_event"]
    assert client.get(f"/api/investigations/{inv_id}/timeline", headers=a).status_code == 200
    graph = client.get(f"/api/investigations/{inv_id}/graph", headers=a).json()
    assert graph["nodes"] and graph["edges"]
    assert client.get(f"/api/evidence/{evidence_id}", headers=a).json()["sha256"]
    inv = client.get(f"/api/investigations/{inv_id}", headers=a).json()
    assert inv["event_count"] == 2 and inv["evidence_count"] == 1 and inv["risk_level"] != "informational"


def test_other_users_cannot_access_case_data(client, two_users):
    a, b, admin = two_users
    inv_id, evidence_id = _create_case_with_evidence(client, a)
    event_id = client.get(f"/api/investigations/{inv_id}/events", headers=a).json()[0]["id"]

    for other in (b, admin):  # another analyst AND an admin: no implicit access
        for path in (
            f"/api/investigations/{inv_id}",
            f"/api/investigations/{inv_id}/events",
            f"/api/investigations/{inv_id}/events/{event_id}",
            f"/api/investigations/{inv_id}/timeline",
            f"/api/investigations/{inv_id}/graph",
            f"/api/investigations/{inv_id}/evidence",
            f"/api/evidence/{evidence_id}",
        ):
            assert client.get(path, headers=other).status_code == 404, path

        up = client.post(
            f"/api/investigations/{inv_id}/evidence/upload",
            files={"file": ("x.csv", io.BytesIO(SAMPLE_CSV), "text/csv")},
            headers=other,
        )
        assert up.status_code == 404

    # Victim's data is unchanged by the failed attempts.
    assert client.get(f"/api/investigations/{inv_id}", headers=a).json()["evidence_count"] == 1


def test_listing_and_dashboard_are_scoped_to_caller(client, two_users):
    a, b, _ = two_users
    _create_case_with_evidence(client, a)

    assert len(client.get("/api/investigations", headers=a).json()) == 1
    assert client.get("/api/investigations", headers=b).json() == []

    dash_a = client.get("/api/dashboard/summary", headers=a).json()
    dash_b = client.get("/api/dashboard/summary", headers=b).json()
    assert dash_a["evidence_items"] == 1 and sum(dash_a["severity_distribution"].values()) == 2
    assert dash_b["evidence_items"] == 0 and sum(dash_b["severity_distribution"].values()) == 0
    assert dash_b["active_investigations"] == 0 and dash_b["activity"] == []


def test_same_case_id_allowed_across_users_but_not_within_one(client, two_users):
    a, b, _ = two_users
    assert client.post("/api/investigations", json={"case_name": "x", "case_id": "CASE-DUP"}, headers=a).status_code == 201
    assert client.post("/api/investigations", json={"case_name": "x", "case_id": "CASE-DUP"}, headers=b).status_code == 201
    assert client.post("/api/investigations", json={"case_name": "x", "case_id": "CASE-DUP"}, headers=a).status_code == 409


def test_upload_validation(client, two_users):
    a, _, _ = two_users
    inv_id = client.post("/api/investigations", json={"case_name": "v"}, headers=a).json()["id"]
    url = f"/api/investigations/{inv_id}/evidence/upload"
    bad_ext = client.post(url, files={"file": ("evil.exe", io.BytesIO(b"MZ"), "application/octet-stream")}, headers=a)
    assert bad_ext.status_code == 400
    empty = client.post(url, files={"file": ("e.csv", io.BytesIO(b""), "text/csv")}, headers=a)
    assert empty.status_code == 400
    too_big = client.post(url, files={"file": ("big.csv", io.BytesIO(b"a" * (1024 * 1024 + 10)), "text/csv")}, headers=a)
    assert too_big.status_code == 413
