"""Phase 2.5 - retrieval search API tests.

Everything below the HTTP layer is REAL: evidence goes in through the real upload endpoint (parse ->
normalise -> persist -> entity/relationship extraction), is indexed by the real Phase 2.2 service into a
real FAISS file, and is retrieved by the real semantic / graph / hybrid retrievers. Authorization is
exercised with real users and real bearer tokens.

TEST FIXTURE ONLY: ``HashingEmbedder``. The suite must run without downloading model weights, so the
embedding model is replaced by a deterministic hashed bag-of-words embedder that implements the same
``EmbeddingService`` interface. It gives texts that share words a higher cosine than texts that do not, which
is enough to test the API contract, filters, isolation and error mapping. It says NOTHING about the quality
of the production embedding model, and it is never used outside tests.
"""
import hashlib
import io
import json
import math
import re
from pathlib import Path

import pytest

from app.api.vector_index import get_embedder
from app.core.config import get_settings
from app.database import SessionLocal
from app.main import app
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.schemas.retrieval_api import RetrievalSearchRequest, RetrievalSearchResponse
from app.services.embedding_service import (
    EmbeddingError,
    EmbeddingModelInfo,
    EmbeddingModelLoadError,
    EmbeddingService,
)
from app.services.vector_index_service import IndexStatus, ConsistencyIssue, VectorIndexService
from app.services.vector_index_state import derive_index_state

DIM = 128


class HashingEmbedder(EmbeddingService):
    """Deterministic hashed bag-of-words embedder (test fixture only - see module docstring)."""

    def __init__(self, model_name: str):
        super().__init__(model_name=model_name, device="cpu", batch_size=8)
        self._info = EmbeddingModelInfo(
            model_name=model_name, dimension=DIM, max_seq_length=None, device="cpu", batch_size=8,
            normalized=True, library="test-hashing-embedder",
        )
        self._model = object()

    def load(self):
        return self._info

    def embed_texts(self, texts):
        out = []
        for t in texts:
            if not isinstance(t, str) or not t.strip():
                raise EmbeddingError("empty text")
            v = [0.0] * DIM
            for tok in re.findall(r"[a-z0-9_.\-:]+", t.lower()):
                v[int(hashlib.md5(tok.encode()).hexdigest(), 16) % DIM] += 1.0
            n = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / n for x in v])
        return out


class BrokenEmbedder(HashingEmbedder):
    """Fails like a real model would, with a message that names a (fake) local directory."""

    def __init__(self, model_name: str, exc: Exception):
        super().__init__(model_name)
        self._exc = exc

    @property
    def info(self):
        raise self._exc

    def embed_texts(self, texts):
        raise self._exc


SECRET_DIR = "/srv/secret-models/internal-dir"

EVENTS_A = [
    {"id": "alpha-evt-0001", "timestamp": "2026-02-01T10:00:00Z", "host": "HOST-A", "user": "alice", "event_type": "process_creation",
     "process_name": "powershell.exe", "parent_process": "winword.exe", "command_line": "powershell -enc AAAA",
     "destination_ip": "203.0.113.9"},
    {"id": "alpha-evt-0002", "timestamp": "2026-02-01T10:05:00Z", "host": "HOST-A", "user": "alice", "event_type": "file_creation",
     "process_name": "powershell.exe", "file_path": "C:\\Users\\alice\\Temp\\payload.dll"},
    {"id": "alpha-evt-0003", "timestamp": "2026-02-01T10:10:00Z", "host": "HOST-B", "user": "bob", "event_type": "login_success",
     "source_ip": "203.0.113.9", "session_id": "S-1001"},
    {"id": "alpha-evt-0004", "timestamp": "2026-02-03T08:00:00Z", "host": "HOST-C", "user": "carol", "event_type": "login_success"},
]
# Shares entity NAMES with A (alice, HOST-A, powershell.exe, 203.0.113.9) but is another investigation's evidence,
# plus content that exists ONLY here.
EVENTS_B = [
    {"id": "bravo-evt-0001", "timestamp": "2026-02-01T10:00:00Z", "host": "HOST-A", "user": "alice", "event_type": "process_creation",
     "process_name": "powershell.exe", "parent_process": "explorer.exe", "command_line": "powershell -nop http://c2.evil-b.example.com/x",
     "destination_ip": "203.0.113.9"},
    {"id": "bravo-evt-0002", "timestamp": "2026-02-01T10:30:00Z", "host": "HOST-Z", "user": "zed", "event_type": "process_creation",
     "process_name": "mimikatz.exe", "parent_process": "cmd.exe", "command_line": "mimikatz.exe sekurlsa::logonpasswords",
     "destination_ip": "198.51.100.77"},
]
BYTES_A = json.dumps(EVENTS_A).encode()
BYTES_B = json.dumps(EVENTS_B).encode()
# Needles must be unmistakable. Short ids such as "b-1" / "a-4" are NOT usable: a response is full of UUIDs and
# SHA-256 hex strings, and "...b-1..." occurs inside them by chance, which made this check fail at random.
B_ONLY = ["mimikatz", "HOST-Z", "198.51.100.77", "evil-b", "bravo-evt-0001", "bravo-evt-0002"]
A_ONLY = ["HOST-C", "carol", "alpha-evt-0004", "S-1001"]
Q = "powershell encoded command from winword to 203.0.113.9"
ALL = {"min_score": 0.0, "top_k": 50}


# ------------------------------------------------------------------------------------------- fixtures
@pytest.fixture()
def embedder():
    """Impersonates the configured model id so the status endpoint (which compares against settings) sees a match."""
    emb = HashingEmbedder(get_settings().embedding_model_name)
    app.dependency_overrides[get_embedder] = lambda: emb
    yield emb
    app.dependency_overrides.pop(get_embedder, None)


@pytest.fixture()
def db():
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


class Case:
    def __init__(self, headers, inv_id, user):
        self.headers, self.id, self.user = headers, inv_id, user

    @property
    def url(self):
        return f"/api/investigations/{self.id}/retrieval/search"


@pytest.fixture()
def build_case(client, make_user, login, db, embedder):
    def _build(data: bytes = BYTES_A, *, user=None, index: bool = True, ingest: bool = True) -> Case:
        user = user or make_user()
        headers = login(user.email)
        r = client.post("/api/investigations", json={"case_name": "Retrieval API"}, headers=headers)
        assert r.status_code == 201, r.text
        inv_id = r.json()["id"]
        if ingest:
            r = client.post(
                f"/api/investigations/{inv_id}/evidence/upload",
                files={"file": ("events.json", io.BytesIO(data), "application/octet-stream")}, headers=headers,
            )
            assert r.status_code in (200, 201), r.text
            if index:
                VectorIndexService().build_index(db, inv_id, embedder)
        return Case(headers, inv_id, user)

    return _build


@pytest.fixture()
def case(build_case):
    return build_case()


def post(client, c: Case, body: dict | None = None, *, headers=None, url=None):
    payload = {"query": Q, **ALL, **(body or {})}
    return client.post(url or c.url, json=payload, headers=c.headers if headers is None else headers)


def serialized(resp, *, without_query_echo: bool = False) -> str:
    """The response as text. ``without_query_echo`` drops ``query`` (the server echoes the caller's own query
    text back, so scanning it for words the CALLER typed would prove nothing about what data was returned)."""
    body = resp.json()
    if without_query_echo:
        body = {k: v for k, v in body.items() if k != "query"}
    return json.dumps(body, sort_keys=True)


# ============================================================================================ authn
@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_unauthenticated_requests_are_rejected_for_every_mode(client, case, mode):
    assert post(client, case, {"mode": mode}, headers={}).status_code == 401
    assert post(client, case, {"mode": mode}, headers={"Authorization": "Bearer not-a-token"}).status_code == 401


# ======================================================================================= happy path
def test_hybrid_search_returns_the_full_structured_result(client, case):
    r = post(client, case)
    assert r.status_code == 200, r.text
    body = r.json()
    RetrievalSearchResponse.model_validate(body)  # the declared response schema is the real one
    assert body["mode"] == "hybrid" and body["investigation"]["id"] == case.id
    assert body["hybrid_results"] and body["semantic_results"] and body["graph_results"]
    assert body["result_count"] == len(body["hybrid_results"])
    assert body["retrieval_metadata"]["hybrid"]["formula"]
    assert body["semantic_leg"]["status"] == "ok" and body["graph_leg"]["status"] == "ok"
    assert body["degraded"] is False and body["empty_reason"] is None

    top = body["hybrid_results"][0]
    assert top["rank"] == 1
    for key in ("reasons", "scores", "provenance", "event", "evidence", "retrieval_sources", "content"):
        assert top[key], key
    s = top["scores"]
    assert s["hybrid_score"] == pytest.approx(
        s["semantic_weight"] * s["semantic_score"] + s["graph_weight"] * s["graph_score"] + s["metadata_relevance"]
    )
    # results are ranked best-first
    scores = [h["scores"]["hybrid_score"] for h in body["hybrid_results"]]
    assert scores == sorted(scores, reverse=True)
    assert [h["rank"] for h in body["hybrid_results"]] == list(range(1, len(scores) + 1))
    # the related records the UI links to are present
    assert body["evidence_sources"] and body["related_events"] and body["related_entities"]


def test_semantic_mode_returns_only_semantic_results(client, case):
    r = post(client, case, {"mode": "semantic"})
    assert r.status_code == 200, r.text
    b = r.json()
    RetrievalSearchResponse.model_validate(b)
    assert b["mode"] == "semantic" and b["semantic_results"]
    assert b["graph_results"] == [] and b["hybrid_results"] == []
    assert b["graph_leg"] is None and b["retrieval_metadata"] is None
    assert b["result_count"] == len(b["semantic_results"])
    first = b["semantic_results"][0]
    assert -1.0 <= first["similarity_score"] <= 1.0
    p = first["provenance"]
    assert p["evidence_sha256"] and p["evidence_filename"] == "events.json" and p["evidence_download_path"].startswith("/api/evidence/")
    assert b["query"]["graph_max_depth"] is None and b["query"]["min_score"] == 0.0


def test_graph_mode_returns_only_graph_results_with_paths(client, case):
    r = post(client, case, {"mode": "graph", "query": "what did alice do on HOST-A"})
    assert r.status_code == 200, r.text
    b = r.json()
    RetrievalSearchResponse.model_validate(b)
    assert b["mode"] == "graph" and b["graph_results"]
    assert b["semantic_results"] == [] and b["hybrid_results"] == []
    assert b["semantic_leg"] is None and b["graph_leg"]["seeds"]
    assert b["query"]["min_score"] is None and b["query"]["graph_max_depth"] >= 1
    for g in b["graph_results"]:
        assert g["evidence"]["sha256"] and g["event"]["id"] and g["score_components"]["path_score"] == pytest.approx(g["graph_score"])
        assert len(g["path"]) == g["path_length"]


def test_graph_mode_with_no_matching_entity_is_an_honest_empty_result(client, case):
    r = post(client, case, {"mode": "graph", "query": "zzz nothing here"})
    assert r.status_code == 200
    b = r.json()
    assert b["graph_results"] == [] and b["result_count"] == 0
    assert b["empty_reason"] == "no_query_entities_resolved" and b["degraded"] is False


def test_response_is_deterministic(client, case):
    assert serialized(post(client, case)) == serialized(post(client, case))


def test_top_k_limits_each_mode(client, case):
    for mode, key in (("hybrid", "hybrid_results"), ("semantic", "semantic_results"), ("graph", "graph_results")):
        r = post(client, case, {"mode": mode, "top_k": 2, "query": "alice powershell HOST-A"})
        assert r.status_code == 200
        assert len(r.json()[key]) <= 2, mode


def test_default_mode_is_hybrid_and_defaults_are_echoed(client, case):
    r = client.post(case.url, json={"query": Q, "min_score": 0.0}, headers=case.headers)
    assert r.status_code == 200
    b = r.json()
    assert b["mode"] == "hybrid" and b["query"]["top_k"] == 10 and b["query"]["text"] == Q


# ===================================================================================== validation
@pytest.mark.parametrize(
    "bad",
    [
        {"query": ""}, {"query": "   "}, {"query": "x" * 2001}, {"query": "bad\x00char"},
        {"top_k": 0}, {"top_k": 51}, {"top_k": "ten"}, {"top_k": 2.5},
        {"min_score": 1.5}, {"min_score": -0.1},
        {"mode": "keyword"}, {"mode": ""},
        {"severity": ["catastrophic"]}, {"severity": []},
        {"host": "   "}, {"user": ""}, {"event_type": "x" * 300},
        {"graph_max_depth": 0}, {"graph_max_depth": 5},
        {"start_time": "not-a-date"},
        {"start_time": "2026-02-02T00:00:00Z", "end_time": "2026-02-01T00:00:00Z"},
        {"source_type": ["file"]},
        {"unknown_field": 1},
        {"investigation_id": "00000000-0000-0000-0000-000000000000"},  # the investigation comes from the URL only
    ],
)
def test_invalid_requests_are_422(client, case, bad):
    r = post(client, case, bad)
    assert r.status_code == 422, (bad, r.text)
    assert "detail" in r.json()


def test_missing_query_is_422(client, case):
    assert client.post(case.url, json={"top_k": 5}, headers=case.headers).status_code == 422
    assert client.post(case.url, json={}, headers=case.headers).status_code == 422


def test_request_schema_is_the_declared_one():
    RetrievalSearchRequest(query="x", mode="graph", top_k=3, severity=["high"], host="H", user="u", event_type="t")


# =================================================================================== authorization
@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_other_users_investigation_is_403_and_leaks_nothing(client, case, make_user, login, mode):
    mallory = login(make_user().email)
    r = post(client, case, {"mode": mode}, headers=mallory)
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["code"] == "investigation_access_denied"
    text = r.text
    for needle in ("HOST-A", "alice", "203.0.113.9", "events.json", "powershell"):
        assert needle not in text


@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_unknown_investigation_is_404(client, case, mode):
    r = post(client, case, {"mode": mode}, url="/api/investigations/00000000-0000-4000-8000-000000000000/retrieval/search")
    assert r.status_code == 404 and r.json()["detail"]["code"] == "investigation_not_found"


def test_malformed_investigation_id_is_404_not_500(client, case):
    for bad in ("not-a-uuid", "123", "..%2F..%2Fetc"):
        r = post(client, case, url=f"/api/investigations/{bad}/retrieval/search")
        assert r.status_code in (403, 404), (bad, r.status_code)
        assert r.status_code != 500


def test_authorization_is_not_bypassable_with_a_forged_token(client, case):
    assert post(client, case, headers={"Authorization": "Bearer " + "a.b.c"}).status_code == 401


def test_inactive_user_is_rejected(client, case, db):
    from app.models.user import User

    u = db.get(User, case.user.id)
    u.is_active = False
    db.commit()
    try:
        assert post(client, case).status_code == 401
    finally:
        u.is_active = True
        db.commit()


# ======================================================================================== isolation
@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_investigations_are_isolated_from_each_other(client, build_case, mode):
    a = build_case(BYTES_A)
    b = build_case(BYTES_B)
    # Query names entities and content that exist in BOTH, plus terms that exist in only one.
    q = "alice powershell HOST-A 203.0.113.9 mimikatz HOST-Z carol HOST-C"
    ra = post(client, a, {"mode": mode, "query": q})
    rb = post(client, b, {"mode": mode, "query": q})
    assert ra.status_code == 200 and rb.status_code == 200
    ta, tb = serialized(ra, without_query_echo=True), serialized(rb, without_query_echo=True)
    for needle in B_ONLY:
        assert needle not in ta, f"investigation B content {needle!r} leaked into A ({mode})"
    for needle in A_ONLY:
        assert needle not in tb, f"investigation A content {needle!r} leaked into B ({mode})"
    assert a.id in ta and b.id not in ta and b.id in tb and a.id not in tb
    # every id in A's response is a record of A
    for item in ra.json()["semantic_results"] + ra.json()["graph_results"] + ra.json()["hybrid_results"]:
        assert item["investigation_id"] == a.id


def test_evidence_in_results_belongs_to_the_queried_investigation(client, build_case, db):
    a, b = build_case(BYTES_A), build_case(BYTES_B)
    own_a = {e.id for e in db.query(EvidenceFile).filter_by(investigation_id=a.id)}
    r = post(client, a, {"query": "alice powershell HOST-A"})
    ids = {h["evidence"]["id"] for h in r.json()["hybrid_results"]} | {e["id"] for e in r.json()["evidence_sources"]}
    assert ids and ids <= own_a


def test_cannot_search_another_users_investigation_by_swapping_url_and_token(client, build_case):
    a, b = build_case(BYTES_A), build_case(BYTES_B)
    assert client.post(a.url, json={"query": Q, **ALL}, headers=b.headers).status_code == 403
    assert client.post(b.url, json={"query": Q, **ALL}, headers=a.headers).status_code == 403


# ========================================================================================== filters
def _events(db, inv_id):
    return {e.id: e for e in db.query(ForensicEvent).filter_by(investigation_id=inv_id)}


@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_host_filter_restricts_every_result(client, case, db, mode):
    r = post(client, case, {"mode": mode, "host": "host-a", "query": "alice bob carol powershell login HOST-A HOST-B"})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["query"]["filters"]["host"] == "host-a"
    evs = _events(db, case.id)
    items = b["hybrid_results"] + b["semantic_results"] + b["graph_results"]
    assert items
    for it in items:
        eid = it["event"]["id"] if "event" in it else it["event_id"]
        assert evs[eid].host.lower() == "host-a"


@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_user_and_event_type_filters(client, case, db, mode):
    r = post(client, case, {"mode": mode, "user": "alice", "event_type": "process_creation",
                            "query": "alice powershell HOST-A"})
    assert r.status_code == 200
    evs = _events(db, case.id)
    items = r.json()["hybrid_results"] + r.json()["semantic_results"] + r.json()["graph_results"]
    assert items
    for it in items:
        e = evs[it["event"]["id"] if "event" in it else it["event_id"]]
        assert (e.user, e.event_type) == ("alice", "process_creation")


def test_time_range_filter(client, case, db):
    r = post(client, case, {"start_time": "2026-02-01T10:04:00Z", "end_time": "2026-02-01T10:06:00Z",
                            "query": "alice powershell HOST-A file"})
    assert r.status_code == 200
    items = r.json()["hybrid_results"]
    assert items
    for it in items:
        ts = it["event"]["timestamp"]
        assert "2026-02-01T10:04:00" <= ts[:19] <= "2026-02-01T10:06:00"
    assert r.json()["query"]["filters"]["start_time"].startswith("2026-02-01T10:04:00")


def test_severity_filter(client, case, db):
    evs = _events(db, case.id)
    present = sorted({e.severity for e in evs.values()})
    absent = next(s for s in ("critical", "high", "medium", "low", "informational") if s not in present)
    r = post(client, case, {"severity": [absent], "query": "alice powershell HOST-A"})
    assert r.status_code == 200
    assert r.json()["hybrid_results"] == [] and r.json()["empty_reason"]

    r = post(client, case, {"severity": [present[0]], "query": "alice powershell HOST-A"})
    items = r.json()["hybrid_results"]
    assert items and all(it["event"]["severity"] == present[0] for it in items)


def test_filters_that_match_nothing_return_an_honest_empty_result(client, case):
    for mode in ("hybrid", "semantic", "graph"):
        r = post(client, case, {"mode": mode, "host": "NO-SUCH-HOST", "query": "alice powershell HOST-A"})
        assert r.status_code == 200, (mode, r.text)
        b = r.json()
        assert b["result_count"] == 0 and b["empty_reason"], mode
        assert b["hybrid_results"] == [] and b["semantic_results"] == [] and b["graph_results"] == []


def test_source_type_filter(client, case):
    r = post(client, case, {"mode": "semantic", "source_type": ["forensic_event"]})
    assert r.status_code == 200
    assert {x["source_type"] for x in r.json()["semantic_results"]} == {"forensic_event"}


def test_min_score_is_applied_and_never_relaxed(client, case):
    r = post(client, case, {"mode": "semantic", "min_score": 0.999999, "query": "something quite unrelated to anything"})
    assert r.status_code == 200
    b = r.json()
    assert b["semantic_results"] == [] and b["empty_reason"] == "no_results_above_min_score"
    assert b["query"]["min_score"] == pytest.approx(0.999999)


# ===================================================================== availability / degradation
def test_hybrid_without_an_index_degrades_to_graph_only_and_says_so(client, build_case):
    c = build_case(index=False)
    r = post(client, c, {"query": "alice powershell HOST-A"})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["degraded"] is True and b["semantic_leg"]["status"] == "unavailable"
    assert b["semantic_leg"]["reason"] == "vector_index_missing"
    assert b["graph_results"] and b["semantic_results"] == []
    assert b["retrieval_metadata"]["degraded"] is True


def test_semantic_without_an_index_is_404_vector_index_missing(client, build_case):
    c = build_case(index=False)
    r = post(client, c, {"mode": "semantic"})
    assert r.status_code == 404
    d = r.json()["detail"]
    assert d["code"] == "vector_index_missing" and "vector-index/build" in d["hint"]


def test_hybrid_with_nothing_ingested_is_409_retrieval_unavailable(client, build_case):
    c = build_case(ingest=False)
    r = post(client, c)
    assert r.status_code == 409
    d = r.json()["detail"]
    assert d["code"] == "retrieval_unavailable" and d["semantic"]["reason"] == "vector_index_missing"
    assert d["graph"]["reason"] == "investigation_graph_empty"


def test_graph_with_an_empty_investigation_is_an_honest_degraded_200(client, build_case):
    c = build_case(ingest=False)
    r = post(client, c, {"mode": "graph"})
    assert r.status_code == 200
    b = r.json()
    assert b["degraded"] is True and b["graph_results"] == [] and b["empty_reason"] == "investigation_graph_empty"
    assert b["graph_leg"]["status"] == "unavailable"


def test_new_evidence_after_indexing_does_not_block_search_but_is_reported_stale(client, case):
    # Additive evidence leaves every INDEXED document valid, so semantic search keeps working (it only
    # verifies the documents it returns). The gap is surfaced by the status endpoint (see the status tests).
    r = client.post(
        f"/api/investigations/{case.id}/evidence/upload",
        files={"file": ("more.json", io.BytesIO(BYTES_B), "application/octet-stream")}, headers=case.headers,
    )
    assert r.status_code in (200, 201), r.text
    assert post(client, case, {"mode": "semantic"}).status_code == 200
    assert _status(client, case)["state"] == "stale"


def test_indexed_data_that_changed_is_409_for_semantic_and_degrades_hybrid(client, case, db):
    # Make every indexed document disagree with its Phase 1 evidence record (what happens if the evidence
    # row is altered after indexing). Search must refuse to serve it rather than return unverified content.
    ev = db.query(EvidenceFile).filter_by(investigation_id=case.id).one()
    original = ev.sha256
    ev.sha256 = "0" * 64
    db.commit()
    try:
        r = post(client, case, {"mode": "semantic"})
        assert r.status_code == 409 and r.json()["detail"]["code"] == "vector_index_inconsistent"
        assert [i["code"] for i in r.json()["detail"]["issues"]] == ["stale_metadata"]
        r = post(client, case, {"query": "alice powershell HOST-A"})  # hybrid still answers, flagged degraded
        assert r.status_code == 200 and r.json()["degraded"] is True and r.json()["graph_results"]
        assert r.json()["semantic_leg"]["reason"] == "vector_index_inconsistent"
    finally:
        ev.sha256 = original
        db.commit()


def test_incompatible_model_is_409_vector_index_incompatible(client, case):
    other = HashingEmbedder("some-other-model")
    app.dependency_overrides[get_embedder] = lambda: other
    r = post(client, case, {"mode": "semantic"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "vector_index_incompatible"
    assert "vector-index/rebuild" in r.json()["detail"]["hint"]


# ================================================================== no internal paths, ever
def _forbidden_fragments(db, inv_id):
    settings = get_settings()
    frags = {str(settings.upload_path), str(settings.vector_index_path) if hasattr(settings, "vector_index_path") else "", ".faiss",
             "stored_path", "index-r", "/tmp/", "veritrace-tests-"}
    for e in db.query(EvidenceFile).filter_by(investigation_id=inv_id):
        frags.add(e.stored_path)
        frags.add(Path(e.stored_path).name)
    frags.discard("")
    return frags


@pytest.mark.parametrize("mode", ["hybrid", "semantic", "graph"])
def test_successful_responses_expose_no_filesystem_paths(client, case, db, mode):
    text = serialized(post(client, case, {"mode": mode, "query": "alice powershell HOST-A 203.0.113.9"}))
    assert '"hybrid_results": []' not in text or mode != "hybrid"
    for frag in _forbidden_fragments(db, case.id):
        assert frag not in text, f"{frag!r} found in {mode} response"
    # evidence is referenced only through the API download route
    assert "/api/evidence/" in text or mode == "graph" and "download_path" in text


def test_degraded_and_error_responses_expose_no_paths(client, build_case, db, embedder):
    # missing index (degraded hybrid + 404 semantic)
    c = build_case(index=False)
    for resp in (post(client, c, {"query": "alice HOST-A"}), post(client, c, {"mode": "semantic"})):
        for frag in _forbidden_fragments(db, c.id):
            assert frag not in resp.text, frag

    # corrupt index file (sha mismatch) -> 409 without the on-disk location
    c2 = build_case()
    index_dir = get_settings().vector_index_dir if hasattr(get_settings(), "vector_index_dir") else None
    files = list(Path(str(index_dir)).rglob("*.faiss")) if index_dir else []
    assert files, "expected a real index file on disk"
    for f in files:
        if c2.id in str(f):
            f.write_bytes(b"corrupt")
    for resp in (post(client, c2, {"mode": "semantic"}), post(client, c2, {"query": "alice HOST-A"})):
        assert resp.status_code in (200, 409)
        for frag in _forbidden_fragments(db, c2.id) | {str(index_dir)}:
            assert frag not in resp.text, frag


def test_embedding_failures_do_not_echo_exception_text(client, case):
    leak = f"Could not load embedding model '{SECRET_DIR}': OSError no such file"
    app.dependency_overrides[get_embedder] = lambda: BrokenEmbedder(get_settings().embedding_model_name, EmbeddingModelLoadError(leak))
    r = post(client, case, {"mode": "semantic"})
    assert r.status_code == 503 and r.json()["detail"]["code"] == "embedding_unavailable"
    assert SECRET_DIR not in r.text

    app.dependency_overrides[get_embedder] = lambda: BrokenEmbedder(get_settings().embedding_model_name, EmbeddingError(f"boom {SECRET_DIR}"))
    r = post(client, case, {"mode": "semantic"})
    assert r.status_code == 500 and r.json()["detail"]["code"] == "embedding_failed"
    assert SECRET_DIR not in r.text

    # hybrid: the semantic leg degrades; the message that reaches the client is the fixed one
    app.dependency_overrides[get_embedder] = lambda: BrokenEmbedder(get_settings().embedding_model_name, EmbeddingModelLoadError(leak))
    r = post(client, case, {"query": "alice powershell HOST-A"})
    assert r.status_code == 200 and r.json()["degraded"] is True
    assert SECRET_DIR not in r.text
    assert r.json()["semantic_leg"]["reason"] == "embedding_unavailable"
    assert r.json()["retrieval_metadata"]["semantic"]["message"] == r.json()["semantic_leg"]["message"]


# =========================================================================== provenance end to end
def test_provenance_leads_back_to_the_original_uploaded_bytes(client, case, db):
    r = post(client, case, {"query": "powershell winword 203.0.113.9"})
    top = r.json()["hybrid_results"][0]
    ev = top["evidence"]
    assert ev["sha256"] == hashlib.sha256(BYTES_A).hexdigest() and ev["original_filename"] == "events.json"
    assert top["provenance"]["evidence_id"] == ev["id"] and top["provenance"]["event_id"] == top["event"]["id"]
    dl = client.get(ev["download_path"], headers=case.headers)
    assert dl.status_code == 200 and dl.content == BYTES_A
    # the event really is a Phase 1 record of that evidence file
    row = db.get(ForensicEvent, top["event"]["id"])
    assert row is not None and row.investigation_id == case.id and row.evidence_file_id == ev["id"]


# ============================================================================== index status state
def _status(client, c):
    r = client.get(f"/api/investigations/{c.id}/vector-index", headers=c.headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_status_not_indexed(client, build_case):
    s = _status(client, build_case(index=False))
    assert s["state"] == "not_indexed" and s["exists"] is False and s["state_reason"]


def test_status_ready_only_after_a_verified_index(client, case):
    s = _status(client, case)
    assert s["state"] == "ready" and s["healthy"] is True and s["state_reason"] is None
    assert (s["pending_add"], s["pending_update"], s["pending_remove"]) == (0, 0, 0)


def test_status_stale_when_new_evidence_arrives(client, case):
    client.post(
        f"/api/investigations/{case.id}/evidence/upload",
        files={"file": ("more.json", io.BytesIO(BYTES_B), "application/octet-stream")}, headers=case.headers,
    )
    s = _status(client, case)
    assert s["state"] == "stale" and s["pending_add"] > 0 and "new" in s["state_reason"]
    assert s["healthy"] is True  # structurally intact: 'healthy' alone must not be read as 'ready'


def test_status_stale_for_a_different_embedding_model(client, build_case, db):
    c = build_case()
    # re-label the stored index as built by another model
    from app.models.vector_index import VectorIndex

    rec = db.query(VectorIndex).filter_by(investigation_id=c.id).one()
    rec.embedding_model = "another/model"
    db.commit()
    assert _status(client, c)["state"] in ("stale", "failed")


def test_status_failed_when_the_index_file_is_damaged(client, case):
    files = _index_files(case)
    assert files
    files[0].write_bytes(b"corrupt")
    s = _status(client, case)
    assert s["state"] == "failed" and "index_file" not in s and ".faiss" not in json.dumps(s)


def test_status_endpoint_is_owner_only(client, case, make_user, login):
    other = login(make_user().email)
    assert client.get(f"/api/investigations/{case.id}/vector-index", headers=other).status_code == 404
    assert client.get(f"/api/investigations/{case.id}/vector-index", headers={}).status_code == 401


def test_index_build_controls_are_owner_only(client, case, make_user, login):
    other = login(make_user().email)
    for action in ("build", "rebuild"):
        url = f"/api/investigations/{case.id}/vector-index/{action}"
        assert client.post(url, headers=other).status_code == 404
        assert client.post(url, headers={}).status_code == 401


@pytest.mark.parametrize(
    "kwargs, want",
    [
        (dict(exists=False, healthy=False), "not_indexed"),
        (dict(exists=True, healthy=True, pending_add=0, pending_update=0, pending_remove=0), "ready"),
        (dict(exists=True, healthy=True, pending_add=2, pending_update=0, pending_remove=0), "stale"),
        (dict(exists=True, healthy=True, pending_add=0, pending_update=1, pending_remove=0), "stale"),
        (dict(exists=True, healthy=True, pending_add=0, pending_update=0, pending_remove=3), "stale"),
        (dict(exists=True, healthy=True), "stale"),  # pending counts unknown: never "ready"
        (dict(exists=True, healthy=False, issues=[ConsistencyIssue("corrupt_index_file", "x")]), "failed"),
        (dict(exists=True, healthy=False, issues=[ConsistencyIssue("missing_index_file", "x")]), "failed"),
        (dict(exists=True, healthy=False, issues=[ConsistencyIssue("count_mismatch", "x")]), "failed"),
        (dict(exists=True, healthy=False, issues=[ConsistencyIssue("model_mismatch", "x")]), "stale"),
        (dict(exists=True, healthy=False, issues=[ConsistencyIssue("something_new", "x")]), "failed"),
    ],
)
def test_derive_index_state_table(kwargs, want):
    state, reason = derive_index_state(IndexStatus(investigation_id="i", **kwargs))
    assert state == want
    assert (reason is None) == (want == "ready")


# ============================================================== index issue messages never name files
def _index_files(case):
    root = Path(str(get_settings().vector_index_dir))
    return [f for f in root.rglob("*.faiss") if case.id in str(f)]


def _assert_no_index_location(text: str):
    for frag in (".faiss", "index-r", str(get_settings().vector_index_dir), "veritrace-tests-", "/tmp/"):
        assert frag not in text, frag


def test_status_issue_messages_do_not_name_the_index_file_when_it_is_damaged(client, case):
    files = _index_files(case)
    assert files
    files[0].write_bytes(b"corrupt")
    r = client.get(f"/api/investigations/{case.id}/vector-index", headers=case.headers)
    assert r.status_code == 200
    _assert_no_index_location(r.text)
    issue = next(i for i in r.json()["issues"] if i["code"] == "corrupt_index_file")
    assert issue["message"]  # a fixed, human-readable text is still provided


def test_status_issue_messages_do_not_name_the_index_file_when_it_is_missing(client, case):
    files = _index_files(case)
    assert files
    files[0].unlink()
    r = client.get(f"/api/investigations/{case.id}/vector-index", headers=case.headers)
    assert r.status_code == 200 and r.json()["state"] == "failed"
    _assert_no_index_location(r.text)
    assert any(i["code"] == "missing_index_file" for i in r.json()["issues"])


def test_build_and_rebuild_errors_do_not_name_the_index_file(client, case):
    _index_files(case)[0].write_bytes(b"corrupt")
    for action in ("build", "rebuild"):
        r = client.post(f"/api/investigations/{case.id}/vector-index/{action}", headers=case.headers)
        assert r.status_code in (200, 409), (action, r.text)
        _assert_no_index_location(r.text)


def test_sanitize_issue_replaces_raw_messages():
    from app.services.vector_index_state import sanitize_issue

    raw = ConsistencyIssue(
        "corrupt_index_file", "Index file cannot be read by FAISS: RuntimeError: /srv/data/idx/index-r7.faiss: bad magic",
        True, ("d1",),
    )
    out = sanitize_issue(raw)
    assert out["code"] == "corrupt_index_file" and out["document_ids"] == ["d1"] and out["repairable_by_sync"] is True
    assert "/srv" not in out["message"] and ".faiss" not in out["message"] and out["message"]
    # an issue code the mapping does not know still gets a fixed message, never the raw one
    unknown = sanitize_issue(ConsistencyIssue("something_new", "/etc/secret"))
    assert "/etc" not in unknown["message"] and unknown["message"]


# ===================================================================================== OpenAPI
def test_openapi_documents_request_response_filters_errors_and_provenance(client):
    spec = client.get("/openapi.json").json()
    op = spec["paths"]["/api/investigations/{investigation_id}/retrieval/search"]["post"]
    assert op["tags"] == ["retrieval"] and op["summary"]
    desc = op["description"]
    for word in ("hybrid", "semantic", "graph", "Provenance", "SHA-256", "start_time", "severity", "event_type", "host",
                 "top_k", "ranking signals"):
        assert word in desc, word
    for code in ("200", "401", "403", "404", "409", "422", "500", "503"):
        assert code in op["responses"], code
    assert set(op["requestBody"]["content"]["application/json"]["examples"]) == {"hybrid", "semantic", "graph"}

    schemas = spec["components"]["schemas"]
    req = schemas["RetrievalSearchRequest"]["properties"]
    for field in ("query", "mode", "top_k", "min_score", "start_time", "end_time", "severity", "event_type", "host",
                  "user", "source_type", "graph_max_depth"):
        assert field in req, field
    assert req["mode"]["default"] == "hybrid"
    assert schemas["RetrievalSearchRequest"].get("additionalProperties") is False
    resp = schemas["RetrievalSearchResponse"]["properties"]
    for field in ("mode", "query", "investigation", "semantic_results", "graph_results", "hybrid_results",
                  "related_entities", "related_events", "related_relationships", "evidence_sources",
                  "semantic_leg", "graph_leg", "retrieval_metadata", "result_count", "degraded", "empty_reason"):
        assert field in resp, field
    # ranking information + provenance are part of the documented hybrid result
    hybrid = schemas["HybridResult"]["properties"]
    for field in ("scores", "reasons", "provenance", "event", "evidence", "graph", "semantic", "retrieval_sources"):
        assert field in hybrid, field
    assert "evidence_download_path" in schemas["HybridProvenance"]["properties"]
    assert "stored_path" not in json.dumps(spec)
    assert "index_file" not in json.dumps(schemas["VectorIndexStatusOut"])
    assert set(schemas["VectorIndexStatusOut"]["properties"]["state"]["enum"]) == {"not_indexed", "ready", "stale", "failed"}


# ============================================================ legacy Phase 2.3 / 2.4 routes: same no-leak contract
LEGACY = {"semantic-search": "semantic-search", "hybrid-retrieval": "hybrid-retrieval"}


def _legacy_post(client, c, route):
    return client.post(f"/api/investigations/{c.id}/{route}", json={"query": Q, **ALL}, headers=c.headers)


def test_legacy_routes_do_not_echo_embedding_exception_text(client, case):
    leak = f"Could not load embedding model '{SECRET_DIR}': OSError no such file"
    app.dependency_overrides[get_embedder] = lambda: BrokenEmbedder(get_settings().embedding_model_name, EmbeddingModelLoadError(leak))
    r = _legacy_post(client, case, "semantic-search")
    assert r.status_code == 503 and r.json()["detail"]["code"] == "embedding_unavailable"
    assert SECRET_DIR not in r.text and "OSError" not in r.text


def test_legacy_routes_do_not_name_the_index_file_when_it_is_damaged(client, case):
    for f in _index_files(case):
        f.write_bytes(b"corrupt")
    for route in LEGACY.values():
        r = _legacy_post(client, case, route)
        assert r.status_code in (200, 409)
        _assert_no_index_location(r.text)


def test_legacy_routes_report_a_missing_index_without_paths(client, build_case):
    c = build_case(index=False)
    for route in LEGACY.values():
        _assert_no_index_location(_legacy_post(client, c, route).text)
