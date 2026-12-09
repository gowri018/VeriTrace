# Phase 2.5 — Retrieval search API + analyst UI — STATUS

**State: implemented and statically reviewed. NOT executed.** The sandbox this was finished in had no FastAPI,
SQLAlchemy, pytest, FAISS, torch or `node_modules`, and no network, so **no pytest run and no `npm run build` happened**.
Everything below marked "verified" was checked by a method that did not need those packages. Run the commands at the
bottom before trusting it.

## What exists

**Backend (from the earlier partial work, unchanged unless listed in "Changed in this session")**
* `api/retrieval.py`, `schemas/retrieval_api.py`, `services/retrieval/search_service.py`: `POST …/retrieval/search`,
  modes hybrid / semantic / graph, one response envelope, status-code mapping, fixed (non-leaking) error messages.
* `services/vector_index_state.py`: `derive_index_state` → `not_indexed | ready | stale | failed`; exposed as
  `state` / `state_reason` on `GET …/vector-index`.
* `tests/test_retrieval_api.py`.

**Changed in this session**
1. **Index issue messages sanitized** (`vector_index_state.py::SAFE_ISSUE_MESSAGES`, `sanitize_issue`;
   `api/vector_index.py`): status issues are now `code` + fixed text + `repairable_by_sync` + `document_ids`. Raw messages
   such as `Index file 'index-r3.faiss' …` and FAISS exception text (which can contain a full path) go to the log only.
   The build/rebuild 409 body, and the 503/500 embedding messages on those routes, got the same treatment.
2. **OpenAPI failure diagnosed and fixed.** `test_openapi_…` asserts the string `stored_path` appears nowhere in the spec.
   It did: the *download route's* docstring in `api/evidence.py` (Phase 1) said "via `evidence.stored_path`", and
   FastAPI publishes docstrings as operation descriptions. Reworded; no response schema ever contained it.
3. **Frontend built** (was empty): `types/retrieval.ts`, API client functions (`getVectorIndexStatus`,
   `buildVectorIndex`, `rebuildVectorIndex`, `searchRetrieval`), `components/{IndexStatusBar,RetrievalResultCard,
   RetrievalPanel}.tsx`, and a **Retrieval** tab on the investigation page. `toApiError` now understands structured
   (`{code,message,hint}`) and 422-list `detail` values; string details behave as before.
4. Docs: `docs/phase2_5_retrieval_api.md`, README section.

## The 7 failing tests — diagnosis (by reading code; not re-run)

I did not have the pytest output, so this is reasoned, not observed. Confidence is stated per item.

| Test(s) | Cause | Kind | Fix | Confidence |
|---|---|---|---|---|
| `test_investigations_are_isolated_from_each_other` ×3 (hybrid, semantic, graph) | Needles `"b-1"`, `"b-2"`, `"a-4"` are 3-character strings searched for in a JSON blob full of UUIDs and SHA-256 hex; `…b-1…` occurs inside them by chance. | **test defect** | Raw event ids renamed `alpha-evt-000N` / `bravo-evt-000N`; needles updated. | high |
| `test_status_failed_when_the_index_file_is_damaged` | Asserts `.faiss` is absent from the status JSON, but the issue message contained `Index file 'index-rN.faiss' …`. | **real code gap** (the sanitization you hadn't done) | `sanitize_issue` | high |
| `test_openapi_documents_…` | `stored_path` in the Phase 1 download docstring (above). | **real leak in docs** | docstring reworded | high |
| `test_stale_index_is_reported_not_silently_searched` | Expected semantic search to 409 after *uploading more evidence*. Semantic search verifies only the documents it returns; added records are never "inconsistent", only `pending_add`. | **test defect** (wrong expectation) | Split in two: additive evidence → 200 + status `stale`; altered evidence row → 409 `vector_index_inconsistent` + hybrid degraded | high |
| 7th failure | **Not identified.** Remaining candidates I could not rule in or out without a run: `test_host_filter_restricts_every_result` / `test_user_and_event_type_filters` (they read `event_id` from semantic results), `test_degraded_and_error_responses_expose_no_paths`. | unknown | none | — |

Net: the four causes above account for **6** of the 7 (isolation counts as three). Whichever test is still red after
you run the suite, paste its output and it should be a short fix.

New tests added: damaged-file and missing-file status messages contain no `.faiss` / `index-r` / directory; build and
rebuild 409s the same; `sanitize_issue` unit test (including an unknown code); additive-evidence and altered-evidence
stale tests.

## Verified here (no heavy dependencies needed)
* Every backend `.py` file compiles (`py_compile`).
* `derive_index_state`: all 11 rows of the test's table pass, run against the real module with the real issue-code
  constants and stand-in dataclasses. `sanitize_issue` strips file names and paths; every issue code the index service
  emits has a fixed message.
* Frontend: the new TypeScript was type-checked with `tsc` against stub declarations for react / lucide / axios /
  router. No errors in the retrieval types, the API client or the result mapping; the only remaining errors are artifacts of
  the stubs. This is **not** a real `npm run build`.

## NOT verified
* **The full pytest suite** — neither the 7 tests nor any other. Existing embedding tests (`test_embedding_service.py`)
  could not run in the earlier environment either, so the suite as a whole is unverified. The Phase 2.4 report's
  "328 passed, 3 failed" is from its own environment and predates these changes.
* The UI has never been rendered or clicked through.
* Index build/rebuild error paths against a real FAISS file (only reasoned from the code).
* Real embedding model: all tests use deterministic fakes.

## Known gaps / follow-ups
* Phase 2.3 `semantic-search` and 2.4 `hybrid-retrieval` routes still return raw `str(exc)` index messages (can include
  `index-rN.faiss`). Not changed — outside the status-endpoint scope you named.
* Semantic search does not flag evidence *added* after indexing (by design of 2.2/2.3); only the status endpoint does.
* The 3 pre-existing stale tests from the Phase 2.4 report (`test_login_failures…`, `test_other_users_cannot_access…`,
  `test_complete_evidence_to_graph_flow…`) are untouched.
* Weights / priors / `RETRIEVAL_MIN_SCORE` still uncalibrated; no retrieval-quality evaluation.

## Run this first
```
cd backend
pip install -r requirements-dev.txt -r requirements.txt   # CPU torch first if needed, see requirements.txt
pytest tests/test_retrieval_api.py -q
pytest -q                                                 # full suite
cd ../frontend && npm ci && npm run build
```
