# Phase 2.4 — Graph Retrieval + Hybrid GraphRAG

Retrieval only. **No LLM, no agents, no generated answer.** The output is a
`StructuredForensicContext`, the handoff object for Phase 3.

```
Query ─┬─► Semantic retrieval (Phase 2.3, unchanged) ─┐
       └─► Graph retrieval (real Phase 1 graph)      ─┴─► Fusion ─► Dedup ─► Ranking ─► top-k ─► Context
```

## Graph retrieval (`services/retrieval/graph_retriever.py`)
The graph is the real Phase 1 relational model (`Entity`, `Relationship`, `ForensicEvent`, `EvidenceFile`).
Nothing is simulated or loaded wholesale; each hop is one SQL query scoped by `investigation_id`.

1. **Query entity resolution** (`query_entities.py`): candidate tokens are looked up among the
   investigation's real `Entity` rows (ip, host, user, process, domain, hash, file, session). Exact match;
   case-insensitive for user/host/process/domain/hash (Phase 1 identity); bare process name → executable
   (`powershell` → `powershell.exe`, quality 0.8). **Nothing is fabricated**: unknown IP/hash/domain-shaped
   tokens are listed under `unresolved_query_entities` and never become nodes.
2. **Bounded BFS** per seed: depth 0 = events that reference the entity; depth *d* = relationships touching
   the depth *d-1* frontier + the event that evidences each. Both edge directions, direction recorded per step.
3. **Bounds** (reported in `stats.truncated`/`truncation_reasons`, never silent): `GRAPH_MAX_DEPTH` (default 2,
   hard ceiling 4), `GRAPH_MAX_NODES`, `GRAPH_MAX_RELATIONSHIPS`, `GRAPH_MAX_DIRECT_EVENTS`, `GRAPH_MAX_RESULTS`,
   max 10 seeds.
4. **Traceability**: a result is returned only if its event and evidence file exist in the investigation.

Each `GraphResult` carries: seed entity, entity, relationship, connected entity, event, evidence, path,
investigation id, score components, deterministic content.

## Ranking (`scoring.py`, `fusion.py`)
```
semantic_score = clamp(cosine, 0, 1)                      (0 if the semantic leg did not return the record)
path_score     = match_quality × 1/(1+path_length) × relationship_weight
graph_score    = min(1, best path_score + 0.25 × (distinct_seeds − 1))
metadata_rel.  = metadata_weight × severity_factor        (critical 1, high .75, medium .5, low .25, info 0)
hybrid_score   = w_sem×semantic_score + w_graph×graph_score + metadata_rel        weights ≥0, sum = 1
```
Defaults: `HYBRID_SEMANTIC_WEIGHT=0.5`, `HYBRID_GRAPH_WEIGHT=0.4`, `HYBRID_METADATA_WEIGHT=0.1`.
**`hybrid_score` is a retrieval ranking score, not a probability.** Weights, relationship-type priors and the
severity scale are documented heuristics, **uncalibrated**. Scores are absolute (not batch-relative).
Records are keyed `(source_type, source_id)`; the same record found by both legs, from several seeds, or via
several paths becomes one result. Ties break deterministically.

## Availability
| Situation | Behaviour |
|---|---|
| No query entity resolves | graph leg `empty` / `no_query_entities_resolved`; semantic continues |
| Vector index missing / stale / incompatible, embedding failure | semantic leg `unavailable` + reason; **graph-only**, `degraded=true` |
| Investigation has no graph | graph leg `unavailable` / `investigation_graph_empty`; semantic continues |
| Both legs unavailable | `HybridRetrievalUnavailableError` (API 409) — never an empty-looking success |
| Not owner / unknown | 403 / 404 before anything is read |

## Isolation
Every query filters `investigation_id`; entities at the far end of an edge must be in the investigation;
explicit seed ids from another investigation are rejected. A final, independent check re-verifies **every**
id in the context (entities, relationships, events, evidence, vector documents) against the database and
raises `IsolationViolationError` instead of returning anything outside the investigation.

## API
`POST /api/investigations/{id}/hybrid-retrieval` — body: `query`, `top_k`, `min_score`, `graph_max_depth`,
filters (`start_time`, `end_time`, `severity[]`, `event_type`, `host`, `user`, `source_type[]`).
Filters apply to the evidencing event on both legs, before ranking/traversal.

## Known limits
* A `Relationship` stores one `source_event_id` (first event that produced the edge) — Phase 1 data model.
* Phase 1 domain extraction only recognises names with ≥3 labels (`c2.evil.example.com`); two-label domains such as `evil.com` or `evil.example` are never extracted as domain entities, so they cannot be graph seeds (Phase 1 behaviour, not changed here).
* Entity linking is lexical (a query word equal to a user named `SYSTEM` matches it); no fuzzy/NER.
* Tests use a tiny random embedding model: they prove mechanics, not semantic quality (opt-in `real_model` test in 2.3).
