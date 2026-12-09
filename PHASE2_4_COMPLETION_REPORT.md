# VeriTrace — Phase 2.4 — Graph Retrieval + Hybrid GraphRAG — Completion Report

Scope held: retrieval only. No LLM reasoning, no agents, no orchestration, no frontend.

## Graph retrieval implementation
`services/retrieval/graph_retriever.py` (replaces the stub; Phase 1 `subgraph_for_investigation` /
`neighbors_of` kept). Seeds = entities in the query that EXIST in the investigation (`query_entities.py`,
lexical lookup against real `Entity` rows; unknown IP/hash/domain tokens are reported as unresolved, never
created). Bounded BFS over real `Relationship` rows (one SQL query per hop, both directions), plus direct
events per seed entity; each result carries seed entity, entity, relationship, connected entity, event,
evidence, path, investigation id, score components. Bounds: depth (default 2, hard max 4), nodes, relationships,
direct events, results, seeds — hitting any is reported in `stats.truncation_reasons`. Results without a
traceable event + evidence file are skipped and counted.

## Hybrid ranking formula
```
semantic_score = clamp(cosine,0,1)            (0 if semantic leg did not return the record)
path_score     = match_quality × 1/(1+path_length) × relationship_weight
graph_score    = min(1, best path_score + 0.25×(distinct_seeds−1))
metadata_rel.  = 0.1 × severity_factor        (crit 1, high .75, med .5, low .25, info 0)
hybrid_score   = 0.5×semantic + 0.4×graph + metadata_rel        (weights ≥0, sum 1, configurable)
```
A ranking score, not a probability; priors/weights are documented and UNCALIBRATED. Fusion keys on
`(source_type, source_id)`: one result per record regardless of leg/seed/path; deterministic tie-breaks.

## Structured context schema (`schemas/hybrid_retrieval.py`)
`StructuredForensicContext`: `query`, `investigation`, `semantic_results`, `graph_results`, `hybrid_results`,
`related_entities`, `related_events`, `related_relationships`, `evidence_sources`, `retrieval_metadata`
(+ `schema_version`). Each `HybridResult` has retrieval_sources, reasons (deterministic templates), content,
event, evidence, semantic signal, graph signal (path), score breakdown, provenance. Deterministic (no
timestamps/random ids), lossless JSON round trip, no prose fields. API: `POST
/api/investigations/{id}/hybrid-retrieval`.

## Behaviour when a leg is missing
Missing/stale/incompatible vector index or embedding failure → graph-only, `degraded=true` with a reason.
Empty graph → semantic-only. Both unavailable → `HybridRetrievalUnavailableError` (API 409).
Isolation: all queries scoped; far-end entities must belong to the investigation; a final check re-verifies
every id in the context against the DB (`IsolationViolationError`).

## Tests executed (real results)
* `tests/test_hybrid_retrieval.py`: **67 passed** (graph, direct entity ×8 types, multi-hop, bounds, semantic
  integration, fusion, dedup, ranking, provenance, temporal, severity, isolation, no-result, missing graph,
  missing index, structured context, API, scope guards, and the full chain
  EVENT→ENTITY→RELATIONSHIP→GRAPH→VECTOR→HYBRID→ORIGINAL EVIDENCE with byte-identical evidence download).
* Full suite: **328 passed, 2 skipped, 3 failed** (baseline before my changes: 261 passed, 3 failed, 2 skipped).
* Mutation checks: removing investigation scoping, over-deepening traversal, and disabling dedup each made a
  specific test fail; code restored afterwards.
* Modified one Phase 2.3 test: it asserted the hybrid stub raises `NotImplementedError`; now asserts the real class.

## Pre-existing failures (NOT caused by this phase, not fixed)
1. `test_auth_api::test_login_failures_are_indistinguishable` — compares `request_id`, which differs per request.
2. `test_authorization::test_other_users_cannot_access_case_data` — passes a `User` object as headers.
3. `test_evidence_pipeline::test_complete_evidence_to_graph_flow...` — expects `…Z`, code emits `…+00:00`.
All three are test defects.

## Caveats / findings
* Tests use a tiny random embedding model (all cosines ≈0.96): they prove mechanics, not semantic quality.
  The real `BAAI/bge-small-en-v1.5` model was NOT run here. Weights/priors need tuning on real cases.
* Phase 1 only extracts domains with ≥3 labels (`evil.com` is never an entity) — limits graph seeding.
* A `Relationship` stores only its first `source_event_id`.
* Entity linking is lexical (no fuzzy matching/NER); common words equal to an entity name will match it.
* Sandbox note: torch/sentence-transformers had to be installed from PyPI (CUDA wheel); requirements unchanged.

## Remaining work for Session 2.5
* Tune/calibrate weights, priors and `RETRIEVAL_MIN_SCORE` on real cases with the real model; add an
  opt-in real-model hybrid test.
* Decide on fixing Phase 1 domain extraction and multi-event edges (Phase 1 data-model change).
* Optional: semantic-seeded graph expansion (entities of top semantic hits), retrieval evaluation set
  (recall@k), performance testing on large graphs, Postgres run of the SQL (only SQLite exercised).
* Fix the 3 stale pre-existing tests.
* Then Phase 3 consumes `StructuredForensicContext` (agents; not started).
