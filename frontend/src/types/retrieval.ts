// Mirrors backend/app/schemas/retrieval_api.py, hybrid_retrieval.py, semantic_search.py and vector_index.py.
// Only fields the UI reads are typed strictly; keep in sync manually.
import type { Severity } from "./index";

export type RetrievalMode = "hybrid" | "semantic" | "graph";
export type IndexState = "not_indexed" | "ready" | "stale" | "failed";
export type ComponentStatus = "ok" | "empty" | "unavailable";

// ---- Vector index ----
export interface VectorIndexIssue {
  code: string;
  message: string; // fixed, client-safe text (the server never forwards raw messages)
  repairable_by_sync: boolean;
  document_ids: string[];
}

export interface VectorIndexStatus {
  investigation_id: string;
  state: IndexState;
  state_reason: string | null;
  exists: boolean;
  healthy: boolean;
  issues: VectorIndexIssue[];
  embedding_model: string | null;
  embedding_dimension: number | null;
  index_version: number | null;
  revision: number | null;
  document_count: number;
  counts_by_source_type: Record<string, number>;
  pending_add: number | null;
  pending_update: number | null;
  pending_remove: number | null;
  created_at: string | null;
  updated_at: string | null;
  last_built_at: string | null;
}

export interface VectorIndexOperation {
  operation: string;
  investigation_id: string;
  added: number;
  updated: number;
  removed: number;
  unchanged: number;
  embedded: number;
  skipped: { source_type: string; source_id: string; reason: string }[];
  revision: number | null;
  document_count: number;
}

// ---- Search request ----
export interface RetrievalSearchRequest {
  query: string;
  mode: RetrievalMode;
  top_k?: number;
  min_score?: number;
  graph_max_depth?: number;
  start_time?: string;
  end_time?: string;
  severity?: Severity[];
  event_type?: string;
  host?: string;
  user?: string;
  source_type?: ("forensic_event" | "relationship")[];
}

// ---- Shared references ----
export interface EntityRef { id: string; entity_type: string; name: string }
export interface RelationshipRef {
  id: string;
  relationship_type: string;
  source_entity_id: string;
  target_entity_id: string;
  source_event_id: string | null;
}
export interface EventRef {
  id: string;
  timestamp: string | null;
  event_type: string | null;
  host: string | null;
  user: string | null;
  severity: string | null;
  source_file: string | null;
  raw_event_id: string | null;
  evidence_id: string;
}
export interface EvidenceRef {
  id: string;
  sha256: string;
  original_filename: string;
  download_path: string;
}
export interface PathStep {
  from_entity: EntityRef;
  relationship: RelationshipRef;
  to_entity: EntityRef;
  direction: "forward" | "reverse";
}

// ---- Results ----
export interface ResultProvenance {
  investigation_id: string;
  source_type: string;
  source_id: string;
  event_id: string | null;
  relationship_id: string | null;
  source_file: string | null;
  raw_event_id: string | null;
  evidence_id: string;
  evidence_sha256: string;
  evidence_filename: string;
  evidence_download_path: string;
}

export interface SemanticResult {
  rank: number;
  source_id: string;
  source_type: string;
  event_id: string | null;
  evidence_id: string;
  similarity_score: number;
  content: string;
  timestamp: string | null;
  severity: string | null;
  event_type: string | null;
  host: string | null;
  user: string | null;
  provenance: ResultProvenance & { vector_document_id: string };
  investigation_id: string;
}

export interface GraphResult {
  result_id: string;
  result_type: "entity_event" | "relationship";
  investigation_id: string;
  source_type: string;
  source_id: string;
  seed_entity: EntityRef;
  entity: EntityRef;
  relationship: RelationshipRef | null;
  connected_entity: EntityRef | null;
  event: EventRef;
  evidence: EvidenceRef;
  path: PathStep[];
  path_length: number;
  graph_score: number;
  content: string;
}

export interface ScoreBreakdown {
  semantic_score: number;
  graph_score: number;
  metadata_relevance: number;
  hybrid_score: number;
  semantic_weight: number;
  graph_weight: number;
  metadata_weight: number;
}

export interface HybridResult {
  rank: number;
  result_id: string;
  investigation_id: string;
  source_type: string;
  source_id: string;
  retrieval_sources: ("semantic" | "graph")[];
  reasons: { kind: string; detail: string }[];
  content: string;
  event: EventRef;
  evidence: EvidenceRef;
  semantic: { similarity_score: number } | null;
  graph: { graph_score: number; path_length: number; path: PathStep[] } | null;
  scores: ScoreBreakdown;
}

export interface SemanticLegInfo {
  status: ComponentStatus;
  reason: string | null;
  message: string | null;
  embedding_model: string | null;
  result_count: number;
}
export interface GraphLegInfo {
  status: ComponentStatus;
  reason: string | null;
  seeds: { entity: EntityRef; matched_text: string }[];
  unresolved_query_entities: { text: string; detected_kind: string }[];
  result_count: number;
  stats: { truncated: boolean; truncation_reasons: string[] } | null;
}

export interface RetrievalSearchResponse {
  mode: RetrievalMode;
  query: { text: string; mode: RetrievalMode; top_k: number; min_score: number | null; graph_max_depth: number | null };
  investigation: { id: string; case_id: string; case_name: string };
  semantic_results: SemanticResult[];
  graph_results: GraphResult[];
  hybrid_results: HybridResult[];
  semantic_leg: SemanticLegInfo | null;
  graph_leg: GraphLegInfo | null;
  retrieval_metadata: { hybrid: { formula: string; note: string } } | null;
  result_count: number;
  degraded: boolean;
  empty_reason: string | null;
}

// ---- GraphRAG Context (Phase 2 Module 8) ----
export interface GraphRAGContextRequest {
  query: string;
  top_k?: number;
  min_score?: number;
  graph_max_depth?: number;
}

export interface GraphRAGEntityItem {
  id: string;
  entity_type: string;
  name: string;
  first_seen: string | null;
  last_seen: string | null;
  risk_score: number;
  max_severity: Severity;
  event_count: number;
  roles: string[];
  min_path_length: number | null;
  source_event_ids: string[];
}

export interface GraphRAGRelationshipItem {
  id: string;
  relationship_type: string;
  source_entity: EntityRef;
  target_entity: EntityRef;
  source_event_id: string | null;
  timestamp: string | null;
  confidence: number;
  source: string | null;
}

export interface GraphRAGProvenanceItem {
  source_type: string;
  source_id: string;
  event_id: string | null;
  raw_event_id: string | null;
  relationship_id: string | null;
  evidence_id: string;
  evidence_filename: string;
  evidence_sha256: string;
  evidence_download_path: string;
  vector_document_id: string | null;
}

export interface GraphRAGTimelineEvent {
  id: string;
  timestamp: string | null;
  event_type: string | null;
  host: string | null;
  user: string | null;
  process_name: string | null;
  parent_process: string | null;
  command_line: string | null;
  file_path: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  severity: Severity;
  risk_score: number;
  matched_rules: string[];
  source_file: string | null;
  raw_event_id: string | null;
  evidence_id: string | null;
  result_ids: string[];
}

export interface GraphRAGContext {
  query: string;
  investigation_id: string;
  investigation: { id: string; case_id: string; case_name: string; status: string; risk_level: string };
  evidence: HybridResult[];
  evidence_sources: {
    id: string;
    sha256: string;
    original_filename: string;
    file_type: string;
    size_bytes: number;
    download_path: string;
    event_ids: string[];
    result_ids: string[];
  }[];
  entities: GraphRAGEntityItem[];
  relationships: GraphRAGRelationshipItem[];
  timeline: GraphRAGTimelineEvent[];
  attack_paths: import("./index").AttackPathOut[];
  provenance: GraphRAGProvenanceItem[];
  source_ids: Record<string, string[]>;
  retrieval_metadata: {
    degraded: boolean;
    empty_reason: string | null;
    hybrid: { formula: string; note: string };
    semantic: SemanticLegInfo;
    graph: GraphLegInfo;
  };
  grounded: boolean;
}
