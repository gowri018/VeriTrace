"""Tests for the investigation lifecycle (Create/Read/Update/Archive) and
for backend filtering/search/pagination over persisted forensic events."""
import io

import pytest

MIXED_LOG = (
    b"2026-03-01T08:00:00 HOST-X event_type=login_success user=alice source_ip=10.0.0.1\n"
    b"2026-03-01T08:05:00 HOST-X event_type=login_failure user=bob source_ip=10.0.0.2\n"
    b"2026-03-01T09:00:00 HOST-Y event_type=process_creation user=alice process=powershell.exe "
    b'parent_process=winword.exe cmd="powershell -enc AAAA" destination_ip=203.0.113.5\n'
    b"2026-03-02T10:00:00 HOST-Y event_type=network_connection user=bob destination_ip=203.0.113.99\n"
)


@pytest.fixture()
def case(client, make_user, login):
    user = make_user()
    headers = login(user.email)
    inv = client.post("/api/investigations", json={"case_name": "Lifecycle Test"}, headers=headers)
    assert inv.status_code == 201, inv.text
    return client, headers, inv.json()["id"]


@pytest.fixture()
def case_with_events(case):
    client, headers, inv_id = case
    up = client.post(
        f"/api/investigations/{inv_id}/evidence/upload",
        files={"file": ("mixed.log", io.BytesIO(MIXED_LOG), "text/plain")},
        headers=headers,
    )
    assert up.status_code == 200, up.text
    assert up.json()["events_created"] == 4
    return client, headers, inv_id


# ----------------------------------------------------------------- Update -
def test_update_investigation_partial_fields(case):
    client, headers, inv_id = case
    resp = client.patch(
        f"/api/investigations/{inv_id}",
        json={"analyst": "J. Doe", "status": "Investigating"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["analyst"] == "J. Doe"
    assert body["status"] == "Investigating"

    # Unset fields are left untouched.
    again = client.patch(f"/api/investigations/{inv_id}", json={"description": "notes"}, headers=headers)
    assert again.json()["analyst"] == "J. Doe"
    assert again.json()["description"] == "notes"


def test_update_rejects_invalid_status(case):
    client, headers, inv_id = case
    resp = client.patch(f"/api/investigations/{inv_id}", json={"status": "NotARealStatus"}, headers=headers)
    assert resp.status_code == 422


def test_update_cannot_set_status_to_archived_directly(case):
    """Archiving must go through the dedicated endpoint, not a general PATCH,
    so it's always an explicit, auditable action."""
    client, headers, inv_id = case
    resp = client.patch(f"/api/investigations/{inv_id}", json={"status": "Archived"}, headers=headers)
    assert resp.status_code == 422


def test_other_user_cannot_update_investigation(case, make_user, login):
    client, headers, inv_id = case
    other = login(make_user().email)
    resp = client.patch(f"/api/investigations/{inv_id}", json={"analyst": "Intruder"}, headers=other)
    assert resp.status_code == 404


# ---------------------------------------------------------------- Archive -
def test_archive_investigation(case):
    client, headers, inv_id = case
    resp = client.post(f"/api/investigations/{inv_id}/archive", headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "Archived"

    # Idempotent.
    again = client.post(f"/api/investigations/{inv_id}/archive", headers=headers)
    assert again.status_code == 200
    assert again.json()["status"] == "Archived"


def test_archived_investigation_is_immutable(case):
    client, headers, inv_id = case
    client.post(f"/api/investigations/{inv_id}/archive", headers=headers)
    resp = client.patch(f"/api/investigations/{inv_id}", json={"analyst": "Nobody"}, headers=headers)
    assert resp.status_code == 409


def test_archived_investigation_still_readable(case_with_events):
    client, headers, inv_id = case_with_events
    client.post(f"/api/investigations/{inv_id}/archive", headers=headers)
    assert client.get(f"/api/investigations/{inv_id}", headers=headers).status_code == 200
    assert client.get(f"/api/investigations/{inv_id}/events", headers=headers).status_code == 200


# -------------------------------------------------------- filtering/search
def test_event_filtering_by_severity(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(f"/api/investigations/{inv_id}/events", params={"severity": "critical"}, headers=headers)
    assert resp.status_code == 200
    events = resp.json()
    assert events and all(e["severity"] == "critical" for e in events)


def test_event_filtering_by_host(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(f"/api/investigations/{inv_id}/events", params={"host": "HOST-X"}, headers=headers)
    events = resp.json()
    assert len(events) == 2
    assert all(e["host"] == "HOST-X" for e in events)


def test_event_filtering_by_user(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(f"/api/investigations/{inv_id}/events", params={"user": "alice"}, headers=headers)
    events = resp.json()
    assert len(events) == 2
    assert all(e["user"] == "alice" for e in events)


def test_event_filtering_by_event_type(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(
        f"/api/investigations/{inv_id}/events", params={"event_type": "login_failure"}, headers=headers
    )
    events = resp.json()
    assert len(events) == 1
    assert events[0]["event_type"] == "login_failure"


def test_event_filtering_by_date_range(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(
        f"/api/investigations/{inv_id}/events",
        params={"start_date": "2026-03-02T00:00:00Z"},
        headers=headers,
    )
    events = resp.json()
    assert len(events) == 1
    assert events[0]["event_type"] == "network_connection"


def test_event_free_text_search(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(f"/api/investigations/{inv_id}/events", params={"q": "powershell"}, headers=headers)
    events = resp.json()
    assert len(events) == 1
    assert events[0]["process_name"] == "powershell.exe"


def test_event_filtering_rejects_invalid_severity(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(f"/api/investigations/{inv_id}/events", params={"severity": "bogus"}, headers=headers)
    assert resp.status_code == 422


def test_event_pagination(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(f"/api/investigations/{inv_id}/events", params={"limit": 2, "offset": 0}, headers=headers)
    assert resp.status_code == 200
    page1 = resp.json()
    assert len(page1) == 2
    assert resp.headers["X-Total-Count"] == "4"
    assert resp.headers["X-Limit"] == "2"
    assert resp.headers["X-Offset"] == "0"

    page2 = client.get(f"/api/investigations/{inv_id}/events", params={"limit": 2, "offset": 2}, headers=headers).json()
    assert len(page2) == 2
    assert {e["id"] for e in page1}.isdisjoint({e["id"] for e in page2})


def test_timeline_supports_same_filtering_and_pagination(case_with_events):
    client, headers, inv_id = case_with_events
    resp = client.get(
        f"/api/investigations/{inv_id}/timeline", params={"host": "HOST-Y", "limit": 1}, headers=headers
    )
    assert resp.status_code == 200
    assert resp.headers["X-Total-Count"] == "2"
    assert len(resp.json()) == 1


# --------------------------------------------------------- empty state ----
def test_empty_investigation_has_no_events_timeline_or_graph(case):
    """An investigation with no evidence uploaded yet must report genuinely
    empty results everywhere - never a fabricated placeholder event/node/edge
    just to make the UI look populated."""
    client, headers, inv_id = case

    events = client.get(f"/api/investigations/{inv_id}/events", headers=headers)
    assert events.status_code == 200
    assert events.json() == []
    assert events.headers["X-Total-Count"] == "0"

    timeline = client.get(f"/api/investigations/{inv_id}/timeline", headers=headers)
    assert timeline.status_code == 200
    assert timeline.json() == []

    graph = client.get(f"/api/investigations/{inv_id}/graph", headers=headers)
    assert graph.status_code == 200
    body = graph.json()
    assert body["nodes"] == []
    assert body["edges"] == []

    evidence = client.get(f"/api/investigations/{inv_id}/evidence", headers=headers)
    assert evidence.json() == []

    inv = client.get(f"/api/investigations/{inv_id}", headers=headers).json()
    assert inv["event_count"] == 0 and inv["evidence_count"] == 0
    assert inv["risk_level"] == "informational"


# ------------------------------------------------- deterministic ordering -
def test_timeline_orders_equal_timestamps_deterministically_across_pages(case):
    """Events sharing the exact same timestamp must still page deterministically:
    a stable secondary sort key means the same request always returns the
    same order, and paginating never drops or duplicates a tied event."""
    client, headers, inv_id = case
    same_ts = "2026-05-01T00:00:00Z"
    tied_log = "".join(
        f"{same_ts} HOST-Z event_type=login_success user=user{i} source_ip=10.0.0.{i}\n"
        for i in range(1, 6)
    ).encode()
    up = client.post(
        f"/api/investigations/{inv_id}/evidence/upload",
        files={"file": ("tied.log", io.BytesIO(tied_log), "text/plain")},
        headers=headers,
    )
    assert up.status_code == 200, up.text
    assert up.json()["events_created"] == 5

    full = client.get(f"/api/investigations/{inv_id}/timeline", headers=headers).json()
    assert len(full) == 5

    # Two independent full-list requests return the exact same order.
    full_again = client.get(f"/api/investigations/{inv_id}/timeline", headers=headers).json()
    assert [e["id"] for e in full] == [e["id"] for e in full_again]

    # Paginating through in pages of 2 reconstructs the same full list, with
    # no event skipped or repeated across the page boundary.
    paged_ids: list[str] = []
    for offset in (0, 2, 4):
        page = client.get(
            f"/api/investigations/{inv_id}/timeline", params={"limit": 2, "offset": offset}, headers=headers
        ).json()
        paged_ids.extend(e["id"] for e in page)
    assert paged_ids == [e["id"] for e in full]


# --------------------------------------------------------- request/error --
def test_all_responses_carry_a_request_id_header(case):
    client, headers, inv_id = case
    ok = client.get(f"/api/investigations/{inv_id}", headers=headers)
    assert "X-Request-ID" in ok.headers

    not_found = client.get("/api/investigations/does-not-exist", headers=headers)
    assert not_found.status_code == 404
    assert "X-Request-ID" in not_found.headers
    assert not_found.json()["request_id"] == not_found.headers["X-Request-ID"]
