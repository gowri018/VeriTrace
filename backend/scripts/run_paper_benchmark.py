"""Reproducible TRACE Research Evaluation Script (Offline CPU, 4 Cases x 5 Baselines).

Measures:
  1. Model load & warmup latency (BAAI/bge-small-en-v1.5, 384-d)
  2. Evidence ingestion + SHA-256 hashing + Knowledge Graph construction time
  3. Per-investigation FAISS IndexIDMap2(IndexFlatIP) build time
  4. 5-baseline comparison (Precision, Recall, F1, Recall@15, Evidence Coverage,
     Verification Rate, Unsupported/Contradicted Rate, Provenance Traceability,
     6-part Explanation Completeness, Latency across 3 repetitions)
  5. Detailed Z3 claim outcomes, missing preconditions, contradictions, and triage scores.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import statistics
import sys
import tempfile
import time

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["ENVIRONMENT"] = "test"

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.core.security import hash_password
from app.database import Base
from app.evaluation.runner import BASELINE_METHODS, EvaluationRunner
from app.models.agent_trace import AgentRun, AgentTrace
from app.models.entity import Entity
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.relationship import Relationship
from app.models.user import User
from app.models.verification import VerificationClaim
from app.services.embedding_service import EmbeddingService
from app.services.evidence_service import ingest_evidence_file
from app.services.vector_index_service import VectorIndexService

CASES = [
    {
        "dir": "case1_phishing_macro_c2",
        "case_id": "CASE-2026-001",
        "case_name": "Phishing Macro & PowerShell C2",
        "host": "HOST-FIN-01",
        "query": "How did winword.exe spawn powershell.exe, download stage2.exe, and connect to external C2 on HOST-FIN-01?",
        "attack_start": "2026-04-02T09:14:00Z",
    },
    {
        "dir": "case2_credential_dump_lateral",
        "case_id": "CASE-2026-002",
        "case_name": "Password Spray, Mimikatz & Lateral Movement",
        "host": "HOST-APP-04",
        "query": "What password spray, mimikatz credential dumping on HOST-APP-04, lateral movement to HOST-DB-02, and exfiltration occurred?",
        "attack_start": "2026-04-05T02:10:00Z",
    },
    {
        "dir": "case3_insider_exfiltration_edge",
        "case_id": "CASE-2026-003",
        "case_name": "Insider Archive Staging & Cloud Exfiltration",
        "host": "HOST-EXEC-09",
        "query": "How did user dkumar archive payroll and customer data with powershell and exfiltrate to 198.51.100.140 on HOST-EXEC-09?",
        "attack_start": "2026-04-08T18:55:00Z",
    },
    {
        "dir": "case4_linux_ssh_webshell",
        "case_id": "CASE-2026-004",
        "case_name": "Linux SSH Brute Force, Webshell & Reverse Shell",
        "host": "WEB-PROD-02",
        "query": "How did SSH brute force lead to shell.php webshell execution, linpeas download, and python3 reverse shell on WEB-PROD-02?",
        "attack_start": "2026-04-09T03:20:00Z",
    },
]

NUM_REPS = 3


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="trace_paper_eval_")
    db_path = pathlib.Path(tmp) / "eval.db"
    upload_dir = pathlib.Path(tmp) / "uploads"
    vector_dir = pathlib.Path(tmp) / "vectors"
    upload_dir.mkdir(parents=True, exist_ok=True)
    vector_dir.mkdir(parents=True, exist_ok=True)

    settings = get_settings()
    settings.upload_dir = str(upload_dir)
    settings.vector_index_dir = str(vector_dir)

    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    t_emb_start = time.perf_counter()
    embedder = EmbeddingService(model_name="BAAI/bge-small-en-v1.5", device="cpu")
    _ = embedder.embed_texts(["warmup query"])
    emb_load_ms = int((time.perf_counter() - t_emb_start) * 1000)

    db = SessionLocal()
    user = User(
        email="researcher@trace.local",
        full_name="TRACE Benchmark",
        hashed_password=hash_password("BenchPass123!"),
        role="admin",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    report = {
        "embedding_model": "BAAI/bge-small-en-v1.5",
        "embedder_warmup_ms": emb_load_ms,
        "repetitions": NUM_REPS,
        "environment": {
            "python": platform.python_version(),
            "os": platform.platform(),
            "cpu_threads": os.cpu_count(),
            "deterministic_agent_mode": True,
            "llm_network_calls": 0,
        },
        "cases": [],
    }

    runner = EvaluationRunner()
    vec_svc = VectorIndexService()

    for spec in CASES:
        inv = Investigation(
            case_id=spec["case_id"],
            case_name=spec["case_name"],
            host=spec["host"],
            analyst="TRACE Benchmark",
            owner_id=user.id,
            status="Investigating",
            risk_level="high",
            investigation_question=spec["query"],
        )
        db.add(inv)
        db.commit()
        db.refresh(inv)

        case_path = REPO_ROOT / "data" / "sample_logs" / spec["dir"]
        files_summary = []
        t_ing0 = time.perf_counter()
        for fpath in sorted(case_path.iterdir()):
            raw = fpath.read_bytes()
            ef, _, _ = ingest_evidence_file(db, inv.id, fpath.name, raw, uploaded_by_id=user.id)
            files_summary.append(
                {
                    "filename": fpath.name,
                    "bytes": len(raw),
                    "sha256_prefix": hashlib.sha256(raw).hexdigest()[:12],
                    "records_processed": ef.records_processed,
                    "records_accepted": ef.events_parsed_count,
                    "records_rejected": ef.records_rejected,
                    "parse_status": ef.parse_status,
                }
            )
        ingest_ms = int((time.perf_counter() - t_ing0) * 1000)

        t_idx0 = time.perf_counter()
        idx_res = vec_svc.rebuild_index(db, inv.id, embedder)
        index_ms = int((time.perf_counter() - t_idx0) * 1000)

        events = list(db.scalars(select(ForensicEvent).where(ForensicEvent.investigation_id == inv.id)))
        entities = list(db.scalars(select(Entity).where(Entity.investigation_id == inv.id)))
        rels = list(db.scalars(select(Relationship).where(Relationship.investigation_id == inv.id)))

        gt_ids = [
            ev.id
            for ev in events
            if ev.timestamp is not None and ev.timestamp.isoformat().replace("+00:00", "Z") >= spec["attack_start"]
        ]

        runs_by_method: dict[str, list] = {m: [] for m in BASELINE_METHODS}
        for _ in range(NUM_REPS):
            exp_rows = runner.run_experiment(
                db,
                inv.id,
                requester_id=user.id,
                query=spec["query"],
                methods=list(BASELINE_METHODS),
                ground_truth_event_ids=gt_ids,
                dataset_name=spec["case_id"],
                embedder=embedder,
                top_k=15,
            )
            for r in exp_rows:
                runs_by_method[r.method].append(r)

        baselines_summary = []
        for method in BASELINE_METHODS:
            rep_rows = runs_by_method[method]
            r0 = rep_rows[0]
            times = [r.execution_time_ms for r in rep_rows]
            ret_lat = [r.metrics["efficiency"]["retrieval_latency_ms"] for r in rep_rows]
            ag_lat = [r.metrics["efficiency"]["agent_execution_time_ms"] for r in rep_rows]
            baselines_summary.append(
                {
                    "method": method,
                    "retrieved_count": len(r0.retrieved_evidence or []),
                    "generated_claims": r0.generated_claims,
                    "verified_claims": r0.verified_claims,
                    "unsupported_claims": r0.unsupported_claims,
                    "execution_time_ms": round(statistics.mean(times), 1),
                    "execution_time_std_ms": round(statistics.pstdev(times), 1),
                    "retrieval_latency_mean_ms": round(statistics.mean(ret_lat), 1),
                    "agent_execution_mean_ms": round(statistics.mean(ag_lat), 1),
                    "metrics": r0.metrics,
                }
            )

        latest_run = db.scalars(
            select(AgentRun).where(AgentRun.investigation_id == inv.id).order_by(AgentRun.started_at.desc())
        ).first()
        traces = list(
            db.scalars(select(AgentTrace).where(AgentTrace.run_id == latest_run.id).order_by(AgentTrace.start_time.asc()))
        ) if latest_run else []
        claims = list(
            db.scalars(
                select(VerificationClaim)
                .where(VerificationClaim.investigation_id == inv.id)
                .where(VerificationClaim.run_id == latest_run.id if latest_run else True)
            )
        )

        report["cases"].append(
            {
                "case_id": spec["case_id"],
                "case_name": spec["case_name"],
                "query": spec["query"],
                "attack_start": spec["attack_start"],
                "total_events": len(events),
                "ground_truth_attack_events": len(gt_ids),
                "benign_noise_events": len(events) - len(gt_ids),
                "total_entities": len(entities),
                "total_relationships": len(rels),
                "vector_count": idx_res.document_count,
                "ingest_ms": ingest_ms,
                "index_build_ms": index_ms,
                "files": files_summary,
                "baselines": baselines_summary,
                "agent_traces": [
                    {
                        "agent_name": tr.agent_name,
                        "status": tr.status,
                        "duration_ms": tr.duration_ms,
                        "tool_calls": len(tr.tools_used or []),
                        "retrieved_evidence_count": len(tr.retrieved_evidence_ids or []),
                    }
                    for tr in traces
                ],
                "verification_claims": [
                    {
                        "claim_id": c.claim_id,
                        "rule_id": c.rule_id,
                        "claim_text": c.claim_text,
                        "status": c.verification_status,
                        "ui_badge": (c.z3_result or {}).get("ui_badge"),
                        "solver_status": (c.z3_result or {}).get("solver_status"),
                        "satisfied_conditions": (c.z3_result or {}).get("satisfied_conditions", []),
                        "missing_conditions": (c.z3_result or {}).get("missing_conditions", []),
                        "contradictions": c.contradictions or [],
                        "triage_risk_score": c.triage_risk_score,
                        "evidence_count": len(c.evidence_ids or []),
                    }
                    for c in claims
                ],
            }
        )

    out_docs = REPO_ROOT / "docs" / "benchmark_results.json"
    out_docs.write_text(json.dumps(report, indent=2), encoding="utf-8")
    out_scratch = pathlib.Path(r"C:\Users\sraja\.gemini\antigravity\brain\720101ae-4e19-458a-93ce-1c3142bf1a1f\scratch\paper_benchmark_results.json")
    out_scratch.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("WROTE:", out_docs)


if __name__ == "__main__":
    main()
