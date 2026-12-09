# Phase 2.7 - Frontend execution and real backend integration

## STATUS: PARTIAL - code changes made, NOT executed/verified end to end

The sandbox this session ran in blocks all package registries (`npm ci` -> HTTP 403,
`x-deny-reason: host_not_allowed`; Python deps such as fastapi are not installed either).
Therefore the following were NOT done and must be run on a networked machine:

- `npm ci`, `npm run build`, `npm run lint` (no `typecheck`/`test` scripts exist in package.json)
- starting backend + frontend, and all 14 manual scenarios (login ... unauthorized investigation)

Nothing here claims they passed. Only a syntax-level `tsc` parse (global TypeScript 6.0.3, no
node_modules) was run: no syntax errors (TS1xxx) in the changed files; type errors that remain
are caused by missing @types/react / node_modules.

## Inspection results (static)
- No runtime mock/fake/demo/sample/hardcoded retrieval data anywhere in `frontend/src` (grep).
- Single API client (`services/api.ts`); no duplicates created.
- Endpoint/method/request fields (query, mode, top_k, min_score, graph_max_depth, start_time,
  end_time, severity, event_type, host, user, source_type) compared with
  `backend/app/schemas/retrieval_api.py` / `semantic_search.py` / `hybrid_retrieval.py`: match.
  Response types for semantic/graph/hybrid, legs, degraded, empty_reason match.
- Index states not_indexed/ready/stale/failed come from the server; Build/Rebuild call the real
  endpoints; "indexing" is shown only while the request is in flight.

## Frontend files changed
- `components/RetrievalPanel.tsx`
- `components/RetrievalResultCard.tsx`
- `pages/InvestigationDetailPage.tsx`

## Gaps fixed
1. `source_type` filter was in the request type but had no UI -> added (Events / Relationships).
2. All backend errors rendered the same -> now distinct: backend unreachable, session expired (401),
   access denied (403), investigation not found, invalid query (422 + client-side range/time
   validation mirroring backend), no indexed data (vector_index_missing, with Build button),
   index not usable (incompatible/inconsistent, with Rebuild button), retrieval unavailable /
   embedding unavailable, generic server failure. A failure is never shown as "No results".
3. Stale index warning shown for semantic/hybrid modes.
4. Degraded empty result titled "No results from the remaining search" instead of plain "No results".
5. Result -> event tracing: new "Event" button opens the existing EventDetailPanel (which shows the
   event and its evidence); result cards now show source type, source file, raw event id, entity /
   relationship / connected entity (graph), full SHA-256, and the authenticated "Original" download.

## Remaining
- Run npm ci / build / lint and the manual scenarios listed in the task.
- Graph tab itself is not yet linked from a result (no entity side panel exists; Phase 2 scope).
- No frontend test runner is configured.
