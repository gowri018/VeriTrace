# VeriTrace

**Verifiable Multi-Agent GraphRAG Framework for Explainable Digital Forensic Triage**
Phase 1: Frontend architecture + core forensic ingestion/normalization/triage backend.

VeriTrace helps a cybersecurity analyst ingest raw forensic evidence (logs, exports),
turn it into normalized events, apply transparent rule-based triage, and explore the
result as a timeline and an entity relationship ("attack") graph. Everything beyond
that — GraphRAG, multi-agent investigation, MITRE mapping, claim verification — is
scaffolded as clearly-labeled, not-yet-implemented interfaces so it can be built on
top of this foundation without rewriting it.

---

## 1. Project Overview

The long-term pipeline:

```
Digital Evidence -> Ingestion -> Normalization -> Entity Extraction -> Knowledge Graph
  -> Vector Retrieval -> GraphRAG -> Multi-Agent Investigation -> Evidence Verification
  -> Explainable Findings -> Analyst Dashboard
```

What Phase 1 (this repo, today) actually implements:

```
Digital Evidence -> Evidence Ingestion -> Normalization -> Rule-Based Triage
  -> Basic Entity/Relationship Extraction -> Forensic Event Storage
  -> Relational Investigation Graph -> Analyst Dashboard
```

Everything past that point (Neo4j, embeddings/vector DB, GraphRAG, LangGraph agents,
MITRE ATT&CK, claim verification) is a **stub interface with a `NotImplementedError`
and a `TODO(PhaseN)` comment** — never a fake result. See section 14, "Roadmap".

---

## 2. Architecture

```
                         +-------------------------+
                         |        Frontend         |
                         |  React + TS + Vite       |
                         |  Tailwind, React Flow,   |
                         |  Recharts                |
                         +------------+-------------+
                                      | REST (axios) / JWT
                                      v
                         +-------------------------+
                         |        Backend           |
                         |  FastAPI + SQLAlchemy     |
                         |  Pydantic                 |
                         +------------+-------------+
                                      |
        +------------------+---------+----------+-------------------+
        v                  v                    v                   v
  Evidence Ingestion   Normalization        Rule-Based Triage   Entity/Relationship
  (parsers/*)          (ForensicEvent)      (triage_service)    Extraction
        |                  |                    |                   |
        +------------------+---------+----------+-------------------+
                                      v
                         +-------------------------+
                         | Relational Investigation |
                         | Graph (Entity/Relation)  |
                         +------------+-------------+
                                      v
                         +-------------------------+
                         |   SQLite (Postgres-ready)|
                         +-------------------------+

  Future integration points (interfaces only, Phase 2+):
    app/agents/*            -> Multi-agent investigation (LangGraph, Phase 5)
    app/services/retrieval/ -> Vector + hybrid GraphRAG retrieval (Phase 3/4)
    app/verification/*      -> Claim verification / provenance (Phase 7)
    graph_service -> Neo4j  -> Real knowledge graph backend (Phase 2)
```

---

## 3. Technology Stack

**Frontend:** React, TypeScript, Vite, Tailwind CSS, React Router, Lucide React,
Axios, React Flow, Recharts.

**Backend:** Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2.0, SQLite (dev),
Alembic (migrations), Uvicorn, pydantic-settings, bcrypt + PyJWT for auth.

---

## 4. Folder Structure

```
veritrace/
├── frontend/            React + TS + Vite SOC dashboard
│   └── src/{components,pages,layouts,hooks,services,types,utils,contexts}
├── backend/
│   └── app/
│       ├── api/          FastAPI routers (auth, investigations, evidence, dashboard)
│       ├── core/          config.py, security.py
│       ├── models/        SQLAlchemy models
│       ├── schemas/        Pydantic request/response schemas
│       ├── parsers/        JSON/CSV/TextLog parsers + factory
│       ├── services/       triage_service, evidence_service, entity_service
│       ├── graph/          graph_service (builds the attack graph)
│       ├── agents/         Phase 5 stub interfaces (evidence/timeline/threat/...)
│       ├── services/retrieval/  semantic (2.3) + graph / hybrid GraphRAG / fusion / scoring (2.4)
│       ├── verification/   Phase 7 stub interfaces (claim, linker, verifier)
│       ├── main.py, database.py, db_migrations.py, cli.py
│   ├── alembic/         Database migrations (alembic upgrade head)
│   └── tests/
├── data/
│   ├── sample_logs/     Example .json/.csv/.log evidence files to upload
│   └── uploads/          Runtime storage for uploaded evidence (gitignored)
├── docs/
├── .env.example
└── README.md
```

---

## 5. ⚠️ A note on this build environment

This codebase was written in a sandbox **with no internet access and no
pre-installed FastAPI/SQLAlchemy/React/Vite packages**, so the install and
run steps below could not be executed here. The backend's core logic
(parsers + rule-based triage) *was* unit-verified directly in that sandbox
using only the Python standard library — see section 12, "Tests Performed."
Everything involving `pip install`, `npm install`, or actually starting the
servers needs to be run on your machine, where you have network access.

---

## 6. Setup Instructions

### Backend installation

```bash
cd backend
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements-dev.txt   # or requirements.txt for runtime only
cp ../.env.example .env         # edit values as needed
```

### Database setup (Alembic)

The application **never** creates or drops tables at startup; the schema is
managed exclusively by Alembic and the API refuses to start against a database
that is not at the current migration head.

```bash
# Still inside backend/, with venv activated and backend/.env in place
alembic upgrade head
```

If you have an old `veritrace.db` created by the pre-Alembic prototype
(`create_all`), back it up and delete it first — its schema lacks ownership
columns and cannot be adopted in place.

### Create the first administrator

There are no default or demo accounts and no public sign-up. Bootstrap an
admin with the setup command (password is prompted for, or taken from
`BOOTSTRAP_ADMIN_PASSWORD` for automation):

```bash
python -m app.cli create-admin --email you@organization.com --full-name "Your Name"
```

Admins can then provision analyst accounts via `POST /api/auth/users`.

### Running the backend

```bash
uvicorn app.main:app --reload --port 8000
```

API docs: http://localhost:8000/docs

### Frontend installation

```bash
cd frontend
npm install
cp .env.example .env
```

### Running the frontend

```bash
npm run dev
```

App: http://localhost:5173

---

## 7. Environment Variables

See `.env.example` (root) — copy the relevant half into `backend/.env` and
`frontend/.env`. Backend variables: `ENVIRONMENT`, `DATABASE_URL`, `JWT_SECRET`,
`JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `CORS_ORIGINS`, `UPLOAD_DIR`,
`MAX_UPLOAD_SIZE_MB`, `ALLOWED_UPLOAD_EXTENSIONS`, `LOG_LEVEL`. Frontend:
`VITE_API_BASE_URL`.

With `ENVIRONMENT=production` the backend fails to start unless `DATABASE_URL`,
a `JWT_SECRET` of at least 32 characters, and explicit (non-`*`) `CORS_ORIGINS`
are provided; API docs are also disabled. In development an unset `JWT_SECRET`
yields a random per-process key.

**Never commit a real `JWT_SECRET` or `.env` file.**

---

## 8. API Endpoints (Phase 1)

```
POST   /api/auth/login
GET    /api/auth/me
POST   /api/auth/users          (admin only)

GET    /api/investigations
POST   /api/investigations
GET    /api/investigations/{id}
PATCH  /api/investigations/{id}                       (Update - partial; blocked once Archived)
POST   /api/investigations/{id}/archive               (Archive - idempotent, terminal state)
GET    /api/investigations/{id}/events                (filterable + paginated, see below)
GET    /api/investigations/{id}/events/{event_id}
GET    /api/investigations/{id}/timeline              (same filters/pagination as /events)
GET    /api/investigations/{id}/graph
GET    /api/investigations/{id}/evidence
POST   /api/investigations/{id}/evidence/upload

GET    /api/evidence/{evidence_id}
GET    /api/evidence/{evidence_id}/download            (original artifact bytes; auth+ownership enforced,
                                                          always served as application/octet-stream)

GET    /api/dashboard/summary
```

Evidence uploads are validated on three independent axes before anything is
parsed: file extension (allow-list), declared MIME/content-type (checked
against a per-extension allow-list, with a generic set of ambiguous types
always accepted — see `app/core/config.py::ALLOWED_CONTENT_TYPES_BY_EXTENSION`),
and file size. Bytes are then strictly decoded as UTF-8 (`app/parsers/base_parser.py::decode_text`);
a file with malformed byte sequences is rejected and the reason is recorded
on `evidence_file.parse_error`, never silently patched with `errors="replace"`.

`/events` and `/timeline` accept optional query parameters `start_date`,
`end_date` (ISO 8601), `severity` (repeatable), `event_type`, `host`, `user`
(substring match), `q` (free-text search across process/command/path/
network/host/user/provider fields), and `limit`/`offset` for pagination.
The response body stays a plain array (the existing frontend contract);
`X-Total-Count`, `X-Limit`, and `X-Offset` response headers carry the
pagination metadata.

Every response also carries an `X-Request-ID` header, and error bodies
(`4xx`/`5xx`) include the same value as `request_id` so a reported problem
can be traced to a specific server-side log line without ever exposing an
internal stack trace to the client.

All routes except `/api/auth/login` require `Authorization: Bearer <token>`.

**Authorization:** every investigation is owned by the user who created it.
Investigations, events, timeline, graph, evidence and dashboard aggregates are
only ever returned to the owner; other users (admins included) receive `404`.
This is enforced server-side in `app/api/deps.py::get_owned_investigation`.

---

## 9. Sample Evidence

The platform ships **no synthetic investigations**. To exercise the parsers
end-to-end, create an investigation and upload the example evidence files in
`data/sample_logs/` from the Evidence tab.

---

## 10. Database Schema (Phase 1)

- **User** — id, email (unique, lowercase), full_name, hashed_password, role (admin/analyst), is_active, timestamps, last_login_at
- **Investigation** — id, owner_id (FK users), case_id (unique per owner), case_name,
  host, analyst, status, risk_level, description, timestamps
- **EvidenceFile** — id, investigation_id, uploaded_by_id, original_filename, stored_path,
  file_type, size_bytes, sha256, parse_status, parse_error, events_parsed_count,
  records_processed, records_rejected, parse_warnings (JSON), parse_rejections (JSON),
  uploaded_at (chain-of-custody metadata)
- **ForensicEvent** — id, investigation_id, evidence_file_id, timestamp,
  event_type, host, user, source_ip, destination_ip, source_port, destination_port,
  protocol, process_name, parent_process, command_line, file_path, hashes (JSON),
  event_id, provider, log_source, severity, risk_score, triage_reasons (JSON),
  matched_rules (JSON), rule_version, raw_event_id, source_file, raw_event (JSON)
- **Entity** — id, investigation_id, entity_type (user/host/process/file/ip/domain/hash/session), name, first_seen, last_seen
- **Relationship** — id, investigation_id, source_entity_id, target_entity_id,
  relationship_type, source_event_id

All relationships use string UUID primary keys so the schema can move to
Postgres (or feed a future Neo4j sync) without ID-format churn.

---

## 11. Currently Implemented Modules

- JWT (PyJWT) auth with bcrypt password hashing, expiring tokens, per-user ownership of all case data, admin-provisioned accounts
- Evidence upload with extension/size validation, stored under `data/uploads/`
- Parser architecture: `BaseParser` + `JSONParser` / `CSVParser` / `TextLogParser`,
  auto-selected by extension via `parser_factory.py`
- Normalization into the `ForensicEvent` model (nullable fields throughout)
- **Rule-Based Initial Triage** (`triage_service.py`) — explicitly not ML;
  every verdict includes plain-language `reasons`
- Deterministic entity/relationship extraction (`entity_service.py`) building
  the relational precursor to the future knowledge graph
- Attack graph generation (`graph_service.py`) served via
  `GET /investigations/{id}/graph`, rendered with React Flow (never hardcoded
  on the frontend)
- Dashboard aggregation (`/dashboard/summary`)
- Full SOC-style dashboard UI: Overview, Investigations, Investigation detail
  (Summary/Evidence/Timeline/Attack Graph tabs), standalone Evidence/Timeline/
  Attack Graph entry pages, and Phase-2 placeholder pages for
  Findings/Verification/MITRE/Agents/Settings

## Planned / Future Modules (interfaces only, no fake behavior)

| Phase | Module | Location |
|---|---|---|
| 2 | Neo4j-backed knowledge graph | replaces `graph_service.py` storage layer |
| 3 | Embeddings + vector DB | **Semantic search implemented (Phase 2.3)**: `app/services/retrieval/semantic_retriever.py`, `POST /api/investigations/{id}/semantic-search` |
| 4 | GraphRAG hybrid retrieval | **Implemented (Phase 2.4)**: `app/services/retrieval/{graph,hybrid}_retriever.py`, `POST /api/investigations/{id}/hybrid-retrieval` (see `docs/phase2_4_hybrid_graphrag.md`) |
| 5 | Multi-agent investigation (LangGraph) | `app/agents/*`, `orchestrator.py` |
| 6 | MITRE ATT&CK mapping | `app/agents/mitre_agent.py` |
| 7 | Evidence verification & provenance | `app/verification/*` |
| 8 | Explainable AI | builds on Phase 7 |
| 9 | Threat intelligence integration | new module, not yet scaffolded |
| 10 | Evaluation / research experiments | new module, not yet scaffolded |

---

## 12. Tests Performed

**Phase 1 Part 2** added `backend/tests/test_evidence_pipeline.py` (real
JSON/CSV/TXT-LOG uploads through the live HTTP API: SHA-256, malformed-record
reporting, oversized/empty/disallowed-extension rejection, path-traversal and
unsafe-filename handling, provenance, entity/relationship extraction, entity
de-duplication across uploads) and `backend/tests/test_investigations_api.py`
(Update/Archive lifecycle, event/timeline filtering by date range, severity,
event type, host, user and free-text search, pagination, request-ID headers).
`test_parsers.py` and `test_triage_service.py` were rewritten/extended for the
`ParseResult` contract and the `matched_rules`/`rule_version` triage fields.

This sandbox has no network access, so `fastapi`/`sqlalchemy`/`pytest` could
not be installed here, and the full suite (including all of the above) has
**not** been executed against a real FastAPI TestClient in this environment -
that must be run on a machine with internet access before relying on it. What
*was* verified directly in this sandbox, using only the Python standard
library (no third-party dependencies required):

- `python3 -m py_compile` over every backend `.py` file, including all
  tests — **zero syntax errors.**
- Direct, dependency-free execution of the rewritten `test_parsers.py` (13
  tests) and `test_triage_service.py` (8 tests) as plain Python functions
  (not via `pytest`, which isn't installed) — **all 21 pass.**
- Direct execution of `JSONParser`, `CSVParser`, and `TextLogParser` against
  the three real files in `data/sample_logs/`, feeding each parsed record
  through `triage_event()` — correct records-processed/accepted/rejected
  counts, correct field extraction, and correct severity/risk_score/
  matched_rules for every record (verified by hand against the file
  contents).
- Manual line-by-line review of `alembic/versions/0002_...py` against the
  current SQLAlchemy models to confirm every new/changed column and CHECK
  constraint is covered (the migration test asserting the Alembic head
  revision was found to be stale at `"0001"` and fixed to `"0002"`).

**Not yet run in this sandbox** (do this after `pip install -r
requirements-dev.txt` on a machine with internet access):
`pytest` (the full suite, including every FastAPI `TestClient`-based test -
this is the great majority of the suite), `alembic upgrade head` against a
throwaway DB to confirm `compare_metadata` reports no drift, `uvicorn
app.main:app`, and a real end-to-end upload through a running server.

---

## 13. Recommended Next Steps

1. On a machine with internet access: `pip install -r backend/requirements.txt`,
   `npm install` in `frontend/`, run `alembic upgrade head` and
   `python -m app.cli create-admin`, then start both
   servers and confirm the acceptance criteria in the project spec end to end
   (login, dashboard, investigations, evidence upload, timeline, attack graph).
2. Run `pytest` in `backend/` and fix anything sandbox-only assumptions missed
   (e.g. exact FastAPI/Pydantic version pins).
3. Once Phase 1 is confirmed working, the next architecturally-significant
   step is Phase 2: swapping the relational Entity/Relationship tables for a
   real Neo4j-backed graph behind the same `GraphRetriever` interface.

---

## 14. Security Considerations

- Passwords are hashed with bcrypt (SHA-256 pre-hash, so long passphrases are never truncated); plaintext is never stored or logged.
- Uploads are validated by extension and size before being written to disk.
- Uploaded content is only ever parsed as data (JSON/CSV/text) — never executed,
  never treated as a shell command, and raw content is shown to the analyst only
  as inert text/JSON in the "Raw Evidence" panel.
- All API input is validated through Pydantic schemas.
- Secrets (`JWT_SECRET`, DB URL) are read from environment variables, never
  hardcoded; `.env` is gitignored; production refuses to start with missing/weak secrets.
- CORS origins come from `CORS_ORIGINS` (explicit list; `*` rejected in production).
- Not yet implemented: login rate-limiting/lockout, token revocation/refresh.

## 15. Research Extensions

This foundation is designed so Phases 2–10 (Neo4j, embeddings/vector search,
GraphRAG, LangGraph multi-agent investigation, MITRE ATT&CK mapping,
claim verification, explainability, threat intel, and formal evaluation)
can be added as new modules behind the existing interfaces
(`GraphRetriever`, `BaseAgent`, `Claim`/`Verifier`) without reshaping the
ingestion, normalization, triage, or frontend layers built in Phase 1.


## Semantic retrieval (Phase 2.3)

`POST /api/investigations/{id}/semantic-search` embeds the query with the configured model, searches that
investigation's persistent FAISS index, and returns real, verified Phase 1 records with cosine scores and a
provenance chain (result -> vector document -> source record -> evidence -> original artifact download).

Body: `query` (1-2000 chars), `top_k` (1-50, default 10), `min_score` (0-1, default `RETRIEVAL_MIN_SCORE`),
optional `start_time`, `end_time`, `severity` (any-of), `event_type`, `host`, `user` (case-insensitive exact),
`source_type`. Filters run **before** ranking. Empty results are honest (`empty_reason`); failures are errors
(403/404/409/422/500/503 with `detail.code`). Settings: `RETRIEVAL_MIN_SCORE` (default 0.5, **uncalibrated** -
tune on real cases), `EMBEDDING_QUERY_INSTRUCTION` (query-only prefix, default empty).
Graph + hybrid retrieval were added in Phase 2.4 (`docs/phase2_4_hybrid_graphrag.md`). Not implemented: LLM reasoning, agents.

## Retrieval search API + UI (Phase 2.5)

`POST /api/investigations/{id}/retrieval/search` searches one investigation in `hybrid` (default), `semantic` or
`graph` mode and always answers with the same envelope. `GET .../vector-index` now includes a server-derived
`state` (`not_indexed` / `ready` / `stale` / `failed`). The analyst UI is the **Retrieval** tab of an investigation.
Index issue messages are fixed per code and never include file names or paths. Details and limits:
`docs/phase2_5_retrieval_api.md`. Still not implemented: LLM reasoning, agents.

# VeriTrace
