// These mirror backend/app/schemas/*.py field-for-field. Keep in sync manually
// for Phase 1; a generated-client step can replace this once the API stabilizes.

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type InvestigationStatus = "New" | "Investigating" | "Contained" | "Resolved" | "Archived";
export type EntityType = "user" | "host" | "process" | "file" | "ip" | "domain" | "hash" | "session";

export interface Investigation {
  id: string;
  case_id: string;
  case_name: string;
  host: string | null;
  analyst: string | null;
  description: string | null;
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
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  event_id: string | null;
}

export interface InvestigationGraph {
  investigation_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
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
  suspicious_events: number;
  critical_findings: number;
  severity_distribution: SeverityDistribution;
  activity: ActivityPoint[];
}

export interface CurrentUser {
  id: string;
  email: string;
  full_name: string;
  role: string;
}
