"""Phase 2 end-to-end proof: test artifact -> Phase 1 parser -> event -> entities/relationships -> graph ->
vector documents -> embeddings -> FAISS -> semantic / graph / hybrid retrieval -> the original artifact.

Everything is real except the embedding model, which is the deterministic ``HashingEmbedder`` test fixture
(no model weights are downloaded in CI). The evidence below exists ONLY in tests; the application database is
never seeded.
"""
import hashlib
import json
from pathlib import Path

from app.core.config import get_settings
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.relationship import Relationship
from app.models.vector_index import VectorIndex, VectorIndexEntry
from tests.test_retrieval_api import (  # noqa: F401  (fixtures + helpers shared with the retrieval API tests)
    BYTES_A,
    EVENTS_A,
    build_case,
    db,
    embedder,
    post,
)

TARGET_RAW_ID = "alpha-evt-0001"  # powershell -enc spawned by winword, beaconing to 203.0.113.9
QUERY = "powershell encoded command spawned by winword connecting to 203.0.113.9"


def test_artifact_to_hybrid_retrieval_is_traceable_end_to_end(client, build_case, db):
    case = build_case(BYTES_A)
    original_sha = hashlib.sha256(BYTES_A).hexdigest()

    # 1) Phase 1 parsed the artifact into normalized events
    ev_file = db.query(EvidenceFile).filter_by(investigation_id=case.id).one()
    assert ev_file.sha256 == original_sha and ev_file.parse_status == "parsed"
    events = db.query(ForensicEvent).filter_by(investigation_id=case.id).all()
    assert len(events) == len(EVENTS_A)
    target = next(e for e in events if e.raw_event_id == TARGET_RAW_ID)
    assert target.evidence_file_id == ev_file.id and target.process_name == "powershell.exe"

    # 2) entities + relationships were derived from that event
    names = {e.name for e in db.query(Entity).filter_by(investigation_id=case.id)}
    assert {"alice", "HOST-A", "powershell.exe", "203.0.113.9"} <= names
    rels = db.query(Relationship).filter_by(investigation_id=case.id, source_event_id=target.id).all()
    assert rels

    # 3) ...and are visible through the Phase 1 graph API
    graph = client.get(f"/api/investigations/{case.id}/graph", headers=case.headers).json()
    assert {"alice", "HOST-A", "powershell.exe", "203.0.113.9"} <= {n["label"] for n in graph["nodes"]}

    # 4) vector documents -> embeddings -> a real FAISS file, persisted in the database
    index = db.query(VectorIndex).filter_by(investigation_id=case.id).one()
    entries = db.query(VectorIndexEntry).filter_by(vector_index_id=index.id).all()
    assert index.document_count == len(entries) > len(events)  # event documents + relationship documents
    faiss_files = [f for f in Path(str(get_settings().vector_index_dir)).rglob("*.faiss") if case.id in str(f)]
    assert faiss_files and faiss_files[0].stat().st_size > 0
    assert any(en.source_id == target.id and en.evidence_sha256 == original_sha for en in entries)

    # 5) every retrieval mode finds the event and traces it to the SAME original artifact
    for mode in ("semantic", "graph", "hybrid"):
        resp = post(client, case, {"mode": mode, "query": QUERY})
        assert resp.status_code == 200, (mode, resp.text)
        body = resp.json()
        results = body[f"{mode}_results"]
        assert results, mode
        # each mode reports provenance in its own shape; normalise to (event id, raw id, evidence id, sha256)
        def trace(r):
            if mode == "graph":
                return r["event"]["id"], r["event"]["raw_event_id"], r["evidence"]["id"], r["evidence"]["sha256"]
            p = r["provenance"]
            return p["event_id"], p["raw_event_id"], p["evidence_id"], p["evidence_sha256"]

        hit = next(r for r in results if trace(r)[0] == target.id)
        assert trace(hit) == (target.id, TARGET_RAW_ID, ev_file.id, original_sha), mode
        assert hit["investigation_id"] == case.id

    hybrid = post(client, case, {"query": QUERY}).json()
    top = hybrid["hybrid_results"][0]
    assert top["provenance"]["event_id"] == target.id and top["provenance"]["evidence_sha256"] == original_sha  # the best hybrid hit is the event the query describes
    assert top["evidence"]["sha256"] == original_sha
    assert top["evidence"]["original_filename"] == "events.json"
    assert set(top["retrieval_sources"]) >= {"semantic", "graph"}  # both legs contributed

    # 6) the evidence reference in the result downloads the byte-identical original
    dl = client.get(top["evidence"]["download_path"], headers=case.headers)
    assert dl.status_code == 200 and dl.content == BYTES_A
    assert json.loads(dl.content)[0]["id"] == TARGET_RAW_ID
