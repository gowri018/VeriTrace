# TRACE

**TRACE — A Verifiable Graph-Augmented Multi-Agent Framework for Evidence-Centric Cyber Forensic Investigation**

TRACE is an open-source Digital Forensics and Incident Response (DFIR) investigation framework designed around strict evidence lineage. Every normalized event, knowledge-graph node and relationship, dense vector embedding, agent reasoning trace, formal Z3 verification outcome, and exported forensic report retains explicit provenance links back to SHA-256 preserved source uploads.

> **Research Integrity Notice:** TRACE reduces unsupported investigative claims through evidence-grounded Z3 rule verification rather than claiming to eliminate hallucinations. Passing symbolic verification confirms that a structured claim satisfies the implemented security rules and persisted evidence records; it does not formally prove that an entire cyberattack occurred or establish pre-upload file authenticity.

---

## Architecture Pipeline

TRACE structures DFIR investigations into five provenance-enforced stages:

1. **Acquisition, Parsing & Initial Triage**
   - Enforces file-extension allowlists, declared MIME checks, bounded upload sizes (`MAX_UPLOAD_SIZE_MB`), and UUID-prefixed storage filenames to prevent path traversal.
   - Computes SHA-256 digests on arrival, isolates raw uploads from derived tables, and refuses executable/raw-binary artifacts (`.exe`, `.dll`, `.pcap`, `.mem`) so uploaded malware is never executed.
   - Parses `.json`, `.jsonl`, `.csv`, `.xml` (raising `EncodingError` on `<!DOCTYPE>`/`<!ENTITY>` tags to block XXE injection), `.evtx` (validating `ElfFile` magic bytes via `python-evtx`), and `.txt`/`.log` streams, logging rejected records in `ParseIssue`.
   - Applies an 8-rule deterministic initial triage scorer (`services/triage_service.py`).
2. **Knowledge Graph & Dense Vector Indexing**
   - Deterministically extracts 9 entity types (`USER`, `HOST`, `PROCESS`, `FILE`, `IP_ADDRESS`, `DOMAIN`, `HASH`, `SESSION`, `EVENT`) and 8 directed relationship types (`logged_into`, `executed`, `spawned`, `created`, `connected_to`, `downloaded`, `modified`, plus encoded-command/session links) behind an abstract `GraphBackend` (Neo4j in production, SQLAlchemy + NetworkX fallback locally).
   - Encodes event and relationship summaries locally using `BAAI/bge-small-en-v1.5` (384-d, L2-normalized) into case-isolated FAISS `IndexIDMap2(IndexFlatIP)` vector stores guarded by SHA-256 drift checks.
3. **Hybrid GraphRAG & Controlled Multi-Agent State Machine**
   - `hybrid_retriever.py` runs dense FAISS search and bounded graph traversal (`max_depth=2`, ceiling `4`, `max_nodes=200`, `max_relationships=1000`, `max_seeds=10`) with hop decay, relation priors, and seed-convergence boosts.
   - `agents/orchestrator.py` executes a fixed workflow (`EvidenceAgent -> [insufficient_evidence gate] -> TimelineAgent -> ThreatAgent -> GraphAgent -> MitreAgent -> Combine`) restricted to 7 audited read-only tools in `AgentToolRegistry`. Supports both OpenAI-compatible HTTP endpoints (`BaseLLMProvider`) and a non-fabricating deterministic test mode when `LLM_API_KEY` is unset.
4. **Formal Z3 Symbolic Verification & Triage Scoring**
   - `ClaimExtractor` and `EvidenceChecker` decompose findings into subject–predicate–object claims, trace `Claim -> Event -> Relationship -> EvidenceFile (SHA-256)` chains, and detect semantic contradictions.
   - `Z3SymbolicVerifier` evaluates 9 multi-precondition security rules via `z3-solver` across 5 mutually exclusive verdicts (`SUPPORTED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, `CONTRADICTED`, `INSUFFICIENT_EVIDENCE`), emitting a 6-part structured explanation (`what_happened`, `why_believed`, `supporting_evidence`, `connecting_relationships`, `verifying_rules`, `uncertainties`) and a heuristic 0–100 Forensic Triage Risk Score.
5. **Analyst Workstation, Audit Trail & Reproducible Evaluation**
   - React + TypeScript interface featuring investigation management, evidence integrity views, interactive timeline, React Flow attack graph, verification breakdown, MITRE ATT&CK review, human-in-the-loop finding disposition, persistent audit logs, 5-baseline research evaluation (`EvaluationRunner`), and 13-section PDF/Markdown/JSON forensic report exports.

---

## Repository Layout

```text
VeriTrace/
├── backend/
│   ├── alembic/versions/       # 9 database migrations (0001–0009)
│   ├── app/
│   │   ├── agents/             # Orchestrator, 5 agents, AgentToolRegistry, traces
│   │   ├── api/                # 14 FastAPI route modules (/api/* + /healthz, /readyz)
│   │   ├── core/               # Config, security, JWT, rate limiting, logging
│   │   ├── evaluation/         # 5-baseline EvaluationRunner & metrics
│   │   ├── graph/              # Entity/relationship extractors, Neo4j/SQL backends
│   │   ├── llm/                # BaseLLMProvider + deterministic fallback
│   │   ├── models/             # SQLAlchemy ORM models (14 tables)
│   │   ├── parsers/            # JSON, JSONL, CSV, XML (XXE-safe), EVTX, TXT/LOG
│   │   ├── retrieval/          # Embeddings, FAISS store, hybrid GraphRAG
│   │   ├── services/           # Evidence, triage, reports (13-section PDF/MD/JSON)
│   │   ├── verification/       # ClaimExtractor, EvidenceChecker, Z3 rules & solver
│   │   ├── cli.py              # Operator CLI (create-admin, vector-index)
│   │   └── main.py             # FastAPI application entrypoint
│   ├── scripts/                # Research evaluation script (run_paper_benchmark.py)
│   ├── tests/                  # Automated unit & component verification tests
│   ├── Dockerfile
│   ├── requirements.txt
│   └── requirements-dev.txt
├── frontend/
│   ├── src/                    # React 18 + TypeScript UI (React Flow, Recharts, Tailwind)
│   ├── .env.example
│   ├── Dockerfile
│   ├── package.json
│   └── vite.config.ts          # Dev server on port 5173
├── docs/                       # Architecture diagrams, evaluation charts, papers
├── .env.example                # Root environment template
├── DEMO_PLAYBOOK.md            # Guided demonstration playbook
└── docker-compose.yml          # PostgreSQL 16 + Neo4j 5.26 + FastAPI + Frontend
```

---

## Quick Start (Local Development)

> **Ports:** Backend FastAPI runs on `http://localhost:8000` (interactive API docs at `http://localhost:8000/docs` in development). Frontend Vite dev server runs on `http://localhost:5173`.

### Option A: Windows PowerShell (Using Existing `.venv` & `node_modules`)

If dependencies are already installed in `backend\.venv` and `frontend\node_modules`:

**Terminal 1 — Backend:**
```powershell
cd c:\Users\sraja\Downloads\repo\backend
.\.venv\Scripts\Activate.ps1
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

**Terminal 2 — Frontend:**
```powershell
cd c:\Users\sraja\Downloads\repo\frontend
npm run dev
```

Create an administrator account the first time you initialize a fresh database (run inside `backend\` with `.venv` active):
```powershell
python -m app.cli create-admin --email analyst@example.org --full-name "Lead Analyst"
```

---

### Option B: Fresh Local Setup (Bare Metal)

#### 1. Configure Environment
```bash
# Linux / macOS
cp .env.example .env
cp frontend/.env.example frontend/.env
```
```powershell
# Windows PowerShell
Copy-Item .env.example .env
Copy-Item frontend\.env.example frontend\.env
```
In development mode (`ENVIRONMENT=development`), TRACE uses SQLite (`sqlite:///./veritrace.db`) by default when `DATABASE_URL` is omitted, falls back cleanly to the SQLAlchemy + NetworkX graph backend if `NEO4J_URI` is blank, and runs agents in non-fabricating deterministic mode when `LLM_API_KEY` is blank.

#### 2. Install & Run Backend
```bash
cd backend
python -m venv .venv
# Activate:
#   Windows PowerShell: .\.venv\Scripts\Activate.ps1
#   Linux / macOS:      source .venv/bin/activate

# Optional (recommended on CPU-only machines to avoid large CUDA wheels):
pip install torch --index-url https://download.pytorch.org/whl/cpu

pip install -r requirements.txt
alembic upgrade head
python -m app.cli create-admin --email analyst@example.org --full-name "Lead Analyst"
uvicorn app.main:app --reload --port 8000
```

#### 3. Install & Run Frontend
Open a second terminal:
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser and sign in with the admin credentials created via `create-admin` (no default demo password exists).

---

## Production Stack with Docker Compose

Starts **PostgreSQL 16**, **Neo4j 5.26 Community**, **FastAPI Backend** (`:8000`), and **Nginx/React Frontend** (`:5173`):

```bash
cp .env.example .env
# Required in .env for Docker / production:
#   POSTGRES_PASSWORD=<strong-db-password>
#   NEO4J_PASSWORD=<strong-neo4j-password>
#   JWT_SECRET=<32+ character random secret>
#   ENVIRONMENT=production

docker compose up --build -d
```

Create the initial administrator user inside the running backend container:
```bash
docker compose exec backend python -m app.cli create-admin --email analyst@example.org --full-name "Lead Analyst"
```

- **Web UI:** `http://localhost:5173`
- **Backend API:** `http://localhost:8000` (`/healthz`, `/readyz`)
- **Neo4j Browser:** `http://localhost:7474`

---

## Command Reference

### Backend Operator CLI (`backend/`)
```bash
# Bootstrap administrator user (reads password interactively or via BOOTSTRAP_ADMIN_PASSWORD)
python -m app.cli create-admin --email analyst@example.org --full-name "Lead Analyst"

# Inspect, incrementally build, or rebuild FAISS index for an investigation
python -m app.cli vector-index status  --investigation-id <uuid>
python -m app.cli vector-index build   --investigation-id <uuid>
python -m app.cli vector-index rebuild --investigation-id <uuid>
```

### Frontend Scripts (`frontend/`)
```bash
npm run dev       # Start Vite development server (http://localhost:5173)
npm run build     # Type-check with TypeScript and build production bundle (dist/)
npm run preview   # Preview production build locally
npm run lint      # Run ESLint across src/
```

### Database Migrations, Health & Backup (`backend/`)
```bash
alembic upgrade head                                     # Apply all migrations (0001–0009)
alembic current                                          # Show current schema revision
pg_dump -U veritrace veritrace > veritrace_backup.sql    # PostgreSQL backup
psql -U veritrace veritrace < veritrace_backup.sql       # PostgreSQL restore
```
- **Liveness:** `GET /health` or `GET /healthz`
- **Readiness:** `GET /readyz`

---

## Testing, Linting & Benchmarks

Install dev dependencies in `backend/`:
```bash
pip install -r requirements-dev.txt
```

Run backend verification tests, linter, and static type checks:
```bash
cd backend
python -m pytest -v
ruff check app tests
mypy app
```

> **Windows Note:** If synchronous unit suites need isolation from local ASGI lifespan teardown on certain Python 3.12 / `anyio` setups, filter full-app ASGI integration tests as needed with `pytest -k`.

Run the offline 5-baseline research evaluation benchmark:
```bash
python backend/scripts/run_paper_benchmark.py
```

---

## Key Environment Variables (`.env.example`)

| Variable | Default / Example | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | `development`, `test`, or `production` (strictly enforces secrets/DB/CORS in `production`) |
| `DATABASE_URL` | `sqlite:///./veritrace.db` (dev) | SQLAlchemy database URL (PostgreSQL required in `production`) |
| `JWT_SECRET` | `32+` char random string | HS256 JWT signing secret (ephemeral if unset in `development`) |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed frontend origins |
| `UPLOAD_DIR` / `VECTOR_INDEX_DIR` | `../data/uploads`, `../data/vector_indexes` | Raw evidence & FAISS persistence directories |
| `GRAPH_BACKEND` / `NEO4J_URI` | `auto` / unset | Uses Neo4j when reachable; falls back to SQLAlchemy + NetworkX |
| `EMBEDDING_MODEL_NAME` / `EMBEDDING_DEVICE` | `BAAI/bge-small-en-v1.5` / `cpu` | Local SentenceTransformers model & device |
| `LLM_PROVIDER` / `LLM_API_KEY` | `auto` / unset | Leave `LLM_API_KEY` blank for deterministic mode; set key + `LLM_BASE_URL` for OpenAI-compatible inference |

---

## Security Posture

- Never executes uploaded artifacts, PowerShell commands, malware samples, or URLs inside evidence files.
- Enforces path-traversal protection (UUID storage prefixes), extension/MIME validation, upload size limits, XXE tag blocking (`<!DOCTYPE>` / `<!ENTITY>`), ownership checks on all `/api` endpoints, rate limiting (`RATE_LIMIT_PER_MINUTE`), and fail-fast migration checks on startup.
- Never ships default administrator passwords in source code; an initial admin must be provisioned explicitly via `python -m app.cli create-admin`.
