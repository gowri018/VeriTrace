# Phase 2.5 — Retrieval search API + analyst UI

Retrieval only. **No LLM, no agents, no generated answer.** Nothing in the Phase 2.3 / 2.4 retrieval
algorithms changed; Phase 2.5 adds a single API envelope over them, a server-derived index state, and a UI.

## API

`POST /api/investigations/{id}/retrieval/search` — body: `query`, `mode` (`hybrid` default | `semantic` | `graph`),
`top_k` (1–50), `min_score`, `graph_max_depth` (1–4) and the filters `start_time`, `end_time`, `severity[]`,
`event_type`, `host`, `user`, `source_type[]`. Unknown fields are rejected (422); the investigation comes only from
the URL.

One response envelope for every mode (`schemas/retrieval_api.py`):

| `mode` | `semantic_results` | `graph_results` | `hybrid_results` + `related_*` + `evidence_sources` |
|---|---|---|---|
| `semantic` | populated | empty | empty |
| `graph` | empty | populated | empty |
| `hybrid` | populated | populated | fused, deduplicated, ranked |

Also: `query` (parameters as applied, defaults filled in), `semantic_leg` / `graph_leg` (status, reason, seeds,
traversal stats), `retrieval_metadata` (hybrid only: formula, weights, fusion counts), `result_count`, `degraded`,
`empty_reason`. Scores are ranking signals, not probabilities.

Errors (`detail.code`): `investigation_access_denied` 403, `investigation_not_found` 404, `vector_index_missing` 404 /
`vector_index_incompatible` 409 / `vector_index_inconsistent` 409 (semantic mode), `retrieval_unavailable` 409 (hybrid,
neither leg could search), `embedding_unavailable` 503, `embedding_failed` 500, `isolation_violation` 500, 422 validation.
Hybrid mode with only one working leg is a **200 with `degraded=true`**, never a silent partial.

## Index state

`GET /api/investigations/{id}/vector-index` now returns `state` and `state_reason`, derived on the server
(`services/vector_index_state.py`): `not_indexed` · `ready` · `stale` · `failed`. `ready` only when the index passed
every structural check and nothing in Phase 1 is un-indexed. An issue code the mapping does not know is never
`ready`. There is deliberately no `indexing` state: builds are synchronous, so the UI shows "Indexing" only while its
own request is in flight.

## No internal paths or raw error text reach a client

* Evidence is referenced by id, SHA-256, original filename and `/api/evidence/{id}/download` only.
* Index **issue messages** are replaced by a fixed text per issue code (`SAFE_ISSUE_MESSAGES`); the status endpoint, and
  the build/rebuild 409s, return `code` + fixed message + `document_ids`. `index_file` is never returned. The raw message
  (which can name `index-rN.faiss` or contain a FAISS/OS path) goes to the server log only.
* Embedding failures return fixed messages; the exception text goes to the log.

## UI

Investigation detail → **Retrieval** tab (`components/RetrievalPanel.tsx`): index status bar with Build / Sync /
Rebuild, query box, mode switch, filters, result cards (score, severity, content, graph path, reasons, evidence file +
SHA-256 + authenticated "Original" download), degraded banner, honest empty states with the server's `empty_reason`.

## Known limits

* Semantic search verifies only the documents it returns, so evidence **added** after indexing does not block search;
  it shows as `stale` in the status. Changed or removed records do block it (409).
* The Phase 2.3 `semantic-search` and Phase 2.4 `hybrid-retrieval` routes still forward raw index error text
  (`str(exc)`); only the 2.5 routes and the vector-index routes are sanitized.
* Weights, priors and `RETRIEVAL_MIN_SCORE` remain uncalibrated (see the Phase 2.4 report).
