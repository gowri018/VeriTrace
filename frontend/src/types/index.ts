// These mirror backend/app/schemas/*.py field-for-field. Keep in sync manually
// for Phase 1; a generated-client step can replace this once the API stabilizes.

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type InvestigationStatus = "New" | "Investigating" | "Contained" | "Resolved" | "Archived";
export type EntityType = "user" | "host" | "process" | "file" | "ip" | "domain" | "hash" | "session" | "event";
export type TriageVerifiedStatus = "UNREVIEWED" | "CONFIRMED" | "FALSE_POSITIVE" | "NEEDS_REVIEW";

export interface Investigation {
  id: string;
  case_id: string;
  case_name: string;
  host: string | null;
  analyst: string | null;
  description: string | null;
  timezone?: string | null;
  investigation_question?: string | null;
  tags?: string[];
  status: InvestigationStatus;
  risk_level: Severity;
  evidence_count: number;
  event_count: number;
  created_at: string;
  updated_at: string;
}

export interface ForensicEvent {
  id: string;
  investigation_id: string;
  evidence_file_id: string | null;
  timestamp: string | null;
  event_type: string | null;
  host: string | null;
  user: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  process_name: string | null;
  parent_process: string | null;
  command_line: string | null;
  file_path: string | null;
  hashes: Record<string, string>;
  event_id: string | null;
  provider: string | null;
  log_source: string | null;
  severity: Severity;
  risk_score: number;
  triage_reasons: string[];
  matched_rules: string[];
  rule_version: string | null;
  triage_verified?: TriageVerifiedStatus;
  triage_verified_note?: string | null;
  triage_verified_at?: string | null;
  raw_event_id: string | null;
  source_file: string | null;
}

export interface ForensicEventDetail extends ForensicEvent {
  raw_event: Record<string, unknown> | null;
}

export interface ParseRejection {
  location: string;
  reason: string;
  raw_fragment: string | null;
}

export interface EvidenceFile {
  id: string;
  investigation_id: string;
  original_filename: string;
  file_type: string;
  content_type: string | null;
  size_bytes: number;
  sha256: string;
  parse_status: "pending" | "parsed" | "failed";
  parse_error: string | null;
  events_parsed_count: number;
  records_processed: number;
  records_rejected: number;
  parse_warnings: string[];
  parse_rejections: ParseRejection[];
  uploaded_at: string;
}

export interface EvidenceUploadResult {
  evidence_file: EvidenceFile;
  events_created: number;
  warnings: string[];
}

export interface GraphNode {
  id: string;
  type: EntityType;
  label: string;
  first_seen: string | null;
  last_seen: string | null;
  event_count: number;
  max_severity: Severity;
  risk_score?: number;
  source_event_ids?: string[];
  provenance?: string[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  event_id: string | null;
  timestamp?: string | null;
  confidence?: number;
  provenance_source?: string | null;
}

export interface InvestigationGraph {
  investigation_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  backend?: string;
}

export interface EntityOut {
  id: string;
  investigation_id: string;
  entity_type: EntityType;
  name: string;
  first_seen: string | null;
  last_seen: string | null;
  risk_score: number;
  max_severity: Severity;
  event_count: number;
  source_event_ids: string[];
}

export interface EntityEventSummary {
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
  source_file: string | null;
  raw_event_id: string | null;
  evidence_file_id: string | null;
}

export interface RelationshipViewOut {
  id: string;
  investigation_id: string;
  relationship_type: string;
  source_entity_id: string;
  source_entity_type: string;
  source_entity_name: string;
  target_entity_id: string;
  target_entity_type: string;
  target_entity_name: string;
  source_event_id: string | null;
  timestamp: string | null;
  confidence: number;
  source: string | null;
}

export interface EntityDetailOut {
  entity: EntityOut;
  related_events: EntityEventSummary[];
  relationships: RelationshipViewOut[];
  neighbors: EntityOut[];
  provenance_files: string[];
}

export interface AttackPathStepOut {
  from_entity_id: string;
  from_entity_type: string;
  from_entity_name: string;
  relationship_id: string;
  relationship_type: string;
  to_entity_id: string;
  to_entity_type: string;
  to_entity_name: string;
  direction: string;
  source_event_id: string | null;
  timestamp: string | null;
  confidence: number;
}

export interface AttackPathOut {
  path_id: string;
  nodes: EntityOut[];
  steps: AttackPathStepOut[];
  score: number;
  max_severity: Severity;
  summary: string;
}

export interface SeverityDistribution {
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}

export interface ActivityPoint {
  date: string;
  event_count: number;
}

export interface DashboardSummary {
  active_investigations: number;
  evidence_items: number;
  failed_evidence_files?: number;
  suspicious_events: number;
  critical_findings: number;
  unresolved_findings?: number;
  severity_distribution: SeverityDistribution;
  activity: ActivityPoint[];
}

export interface CurrentUser {
  id: string;
  email: string;
  full_name: string;
  role: string;
}

// ---- Phase 3 Multi-Agent Investigation & Findings ----
export type ClaimType = "OBSERVATION" | "HYPOTHESIS" | "FINDING";
export type FindingStatus = "HYPOTHESIS" | "SUPPORTED" | "REQUIRES_REVIEW";

export type AnalystDisposition = "UNREVIEWED" | "APPROVED" | "REJECTED" | "NEEDS_MORE_EVIDENCE";

export interface FindingOut {
  id: string;
  investigation_id: string;
  run_id: string | null;
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  claim_type: ClaimType;
  status: FindingStatus;
  evidence_ids: string[];
  entity_ids: string[];
  relationship_ids: string[];
  mitre_techniques: {
    technique_id: string;
    technique_name: string;
    tactic?: string;
    supporting_evidence_ids?: string[];
  }[];
  source_agents: string[];
  verification_status?: VerificationStatus | null;
  triage_risk_score?: number;
  triage_breakdown?: Record<string, unknown>;
  explanation?: StructuredExplanation | Record<string, unknown>;
  analyst_disposition?: AnalystDisposition;
  analyst_notes?: string | null;
  corrected_severity?: Severity | null;
  reviewed_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AgentToolCall {
  tool_name: string;
  arguments: Record<string, unknown>;
  timestamp: string;
  duration_ms: number;
  result_count: number;
  evidence_ids: string[];
  error: string | null;
}

export interface AgentTraceOut {
  id: string;
  run_id: string;
  investigation_id: string;
  agent_name: string;
  status: "completed" | "skipped" | "failed";
  start_time: string;
  end_time: string | null;
  duration_ms: number;
  input_payload: Record<string, unknown>;
  tools_used: AgentToolCall[];
  retrieved_evidence_ids: string[];
  output_payload: Record<string, unknown>;
  errors: string[];
}

export interface AgentRunSummaryOut {
  id: string;
  investigation_id: string;
  query: string;
  status: "running" | "completed" | "insufficient_evidence" | "failed";
  llm_provider: string;
  llm_model: string;
  llm_mode: "deterministic" | "llm";
  research_metrics: Record<string, unknown>;
  error: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface AgentRunDetailOut extends AgentRunSummaryOut {
  state_snapshot: Record<string, unknown>;
  traces: AgentTraceOut[];
  findings: FindingOut[];
}

export interface MitreTechniqueMappingOut {
  technique_id: string;
  technique_name: string;
  tactic: string;
  reason: string;
  supporting_evidence_ids: string[];
  confidence: number;
  investigation_id: string;
  run_id: string | null;
  analyst_status?: "candidate" | "confirmed" | "rejected";
  attck_version?: string;
}

export interface AuditLogOut {
  id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  investigation_id: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  outcome: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface SystemCapabilitiesOut {
  environment: string;
  parser_version: string;
  parsers: { extension: string; format: string; support_level: string; notes: string }[];
  max_upload_size_mb: number;
  graph_backend: string;
  embedding_model: string;
  llm_provider: string;
  llm_mode: string;
  verifier_engine: string;
  rate_limit_per_minute: number;
  integrity_notice: string;
}

export interface LLMStatusOut {
  provider: string;
  model: string;
  mode: string;
  is_deterministic: boolean;
  allowed_tools: string[];
  agents: string[];
}

// ---- Phase 4 Formal Verification, Explainability, Forensic Triage & Evaluation ----
export type VerificationStatus =
  | "SUPPORTED"
  | "PARTIALLY_SUPPORTED"
  | "UNSUPPORTED"
  | "CONTRADICTED"
  | "INSUFFICIENT_EVIDENCE";

export interface StructuredExplanation {
  what_happened?: string;
  why_believed?: string;
  supporting_evidence?: {
    event_id: string;
    timestamp: string | null;
    summary: string;
    event_type: string;
    host?: string | null;
    user?: string | null;
    process_name?: string | null;
    source_file_id?: string;
    source_file?: string;
    sha256?: string;
  }[];
  connecting_relationships?: {
    relationship_id: string;
    type: string;
    source_entity: string;
    target_entity: string;
    source_event_id: string;
    timestamp: string | null;
    confidence: number;
  }[];
  verifying_rules?: {
    rule_id: string;
    rule_name: string;
    status: VerificationStatus;
    solver_result: string;
    satisfied_conditions: string[];
    missing_conditions: string[];
  }[];
  uncertainties?: string[];
  integrity_note?: string;
}

export interface VerificationClaimOut {
  id: string;
  investigation_id: string;
  run_id: string | null;
  finding_id: string | null;
  claim_id: string;
  subject: string;
  predicate: string;
  object: string;
  claim_text: string;
  timestamp_range: (string | null)[];
  evidence_ids: string[];
  source_agent: string;
  confidence: number;
  rule_id: string;
  verification_status: VerificationStatus;
  z3_result: {
    rule_id?: string;
    ui_badge?: string;
    solver_status?: string;
    status?: VerificationStatus;
    rule_satisfied?: boolean;
    has_contradiction?: boolean;
    satisfied_conditions?: string[];
    missing_conditions?: string[];
    model_assignments?: Record<string, boolean>;
    formula?: string;
  };
  evidence_chain: {
    claim_id: string;
    event_id: string;
    raw_event_id?: string | null;
    timestamp?: string | null;
    host?: string | null;
    user?: string | null;
    process?: string | null;
    parent_process?: string | null;
    destination_ip?: string | null;
    file_path?: string | null;
    source_file?: string | null;
    evidence_file_id?: string | null;
    evidence_sha256?: string | null;
  }[];
  provenance: Record<string, unknown>[];
  contradictions: string[];
  explanation: StructuredExplanation;
  triage_risk_score: number;
  triage_breakdown: Record<string, unknown>;
  created_at: string;
}

export interface VerifyResponse {
  investigation_id: string;
  claims_count: number;
  findings_count: number;
  status_counts: Record<string, number>;
  max_triage_risk_score: number;
  claims: VerificationClaimOut[];
  findings: FindingOut[];
}

export interface VerificationSummaryOut {
  total_claims: number;
  total_findings: number;
  verified_findings: number;
  warning_findings: number;
  unverified_findings: number;
  contradicted_findings: number;
  claim_status_counts: Record<string, number>;
  evidence_coverage_pct: number;
  max_triage_risk_score: number;
  avg_triage_risk_score: number;
  integrity_note: string;
}

export interface ForensicReportOut {
  investigation_summary: Record<string, unknown>;
  risk_assessment: {
    forensic_triage_risk_score: number;
    formula: string;
    note: string;
    verification_counts: Record<string, number>;
  };
  attack_timeline: Record<string, unknown>[];
  attack_path: Record<string, unknown>[];
  key_entities: Record<string, unknown>[];
  threat_findings: Record<string, unknown>[];
  mitre_mapping: Record<string, unknown>[];
  evidence_table: Record<string, unknown>[];
  verification_results: Record<string, unknown>[];
  uncertainty: string[];
  analyst_notes: {
    case_notes: string;
    human_supervision_notice: string;
  };
}

export interface EvaluateRequest {
  query: string;
  methods?: string[];
  ground_truth_event_ids?: string[];
  dataset_name?: string;
  top_k?: number;
}

export interface ExperimentRunOut {
  id: string;
  experiment_id: string;
  owner_id: string;
  investigation_id: string;
  dataset: string;
  method: string;
  query: string;
  retrieved_evidence: string[];
  generated_claims: number;
  verified_claims: number;
  unsupported_claims: number;
  execution_time_ms: number;
  metrics: {
    detection?: Record<string, number>;
    retrieval?: Record<string, number | null>;
    verification?: Record<string, number>;
    explainability?: Record<string, number>;
    efficiency?: Record<string, number>;
    integrity_note?: string;
  };
  created_at: string;
}
