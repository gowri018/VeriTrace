# Phase 2 execution & verification report

## Commands actually run (backend/, Python 3.13 venv)
- `pip install -r requirements-dev.txt` (torch 2.14.1, faiss-cpu 1.15.1, sentence-transformers 6.1.0 installed from PyPI; the CPU wheel index returned 403 from the sandbox proxy)
- `pytest tests/test_{embedding_service,vector_documents,vector_index,semantic_retrieval,hybrid_retrieval,retrieval_api}.py -q`
- `pytest -q` (full suite), before and after fixes
- `alembic upgrade head` on a fresh DB; `downgrade -1` / `upgrade head`; `upgrade 0003` then `upgrade head` (existing-DB path)
- `uvicorn app.main:app --port 8765` smoke: `/health` 200, OpenAPI lists vector-index, semantic-search, hybrid-retrieval, retrieval/search

## Results
- Baseline: 7 failed (full suite). Final: **432 passed, 2 skipped, 0 failed** (final full run, 248s).
- Migrations: fresh, down/up, and 0003->0004 all succeed; `test_migrations.py` passes. Vector metadata persistence across reload covered by `test_vector_index.py`.

## Bugs fixed (production)
1. `GET .../graph` returned `first_seen/last_seen` as `+00:00` strings while every other API returns `Z`; `GraphNode` now uses `datetime` so serialization is consistent.
2. Legacy `semantic-search` route returned raw index issue text and raw embedding exception text (`str(exc)`, `{exc}`); now code + fixed message, raw text logged only.
3. Legacy `hybrid-retrieval` 409 returned `str(exc)`; hybrid leg info `message=str(exc)` replaced with fixed safe message at the source.
4. Evidence parsing catch-all stored/returned `str(exc)` for arbitrary exceptions; now logged, client sees a generic message (parser-authored `EncodingError` text kept).
5. Safe-message table moved to `hybrid_retriever.py` (single authority), re-exported by `search_service.py`.

## Tests fixed (contradicted the current contract)
- `test_login_failures_are_indistinguishable`: `request_id` is a per-request correlation id; compared the rest of the body.
- `test_other_users_cannot_access_case_data`: `two_users` returned a User for admin, not auth headers.
- Retrieval no-leak tests: dropped the `"index_file"` substring, which matched the stable public error code `corrupt_index_file`; `.faiss`, `index-r`, directories and temp paths are still asserted absent.

## Tests added
- `tests/test_evidence_to_retrieval_integration.py`: artifact -> parser -> event -> entities/relationships -> graph API -> vector docs -> FAISS file -> semantic/graph/hybrid -> original artifact (sha256 + byte-identical download).
- 3 legacy-route leak regression tests in `tests/test_retrieval_api.py`.

## Remaining blockers / caveats
- **Real embedding model not exercised**: Hugging Face is unreachable from the sandbox (proxy 403). All tests use the in-test deterministic `HashingEmbedder`; retrieval quality with `BAAI/bge-small-en-v1.5` is unverified.
- Duplicate audit: all three retrieval routes delegate to the same retrievers/index service; API-layer error-mapping blocks are still similar across the three route files (shared `classify_index_error` and `safe_message`). Not collapsed further to avoid a rewrite.
- Frontend not touched or built.

## Start the backend
```
cd backend && pip install -r requirements.txt && alembic upgrade head && JWT_SECRET=<32+ random chars> uvicorn app.main:app --port 8000
```
