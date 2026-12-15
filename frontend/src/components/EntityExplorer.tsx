import { ArrowRight, ExternalLink, GitCommit, Search, Shield } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import * as apiService from "../services/api";
import type { EntityDetailOut, EntityOut, EntityType, RelationshipViewOut } from "../types";
import EmptyState from "./EmptyState";
import ErrorState from "./ErrorState";
import LoadingState from "./LoadingState";
import SeverityBadge from "./SeverityBadge";

const ENTITY_TYPES: { value: "" | EntityType; label: string }[] = [
  { value: "", label: "All Types" },
  { value: "user", label: "User" },
  { value: "host", label: "Host" },
  { value: "process", label: "Process" },
  { value: "file", label: "File" },
  { value: "ip", label: "IP" },
  { value: "domain", label: "Domain" },
  { value: "event", label: "Event" },
  { value: "session", label: "Session" },
  { value: "hash", label: "Hash" },
];

const REL_TYPES = [
  "",
  "logged_into",
  "executed",
  "spawned",
  "created",
  "connected_to",
  "downloaded",
  "modified",
  "has_hash",
  "has_session",
  "session_on_host",
];

function formatTs(v?: string | null): string {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

export default function EntityExplorer({
  investigationId,
  onOpenEvent,
}: {
  investigationId: string;
  onOpenEvent?: (eventId: string) => void;
}) {
  const [subView, setSubView] = useState<"entities" | "relationships">("entities");

  // ---- Entities state ----
  const [entities, setEntities] = useState<EntityOut[]>([]);
  const [typeFilter, setTypeFilter] = useState<"" | EntityType>("");
  const [searchQ, setSearchQ] = useState("");
  const [entitiesLoading, setEntitiesLoading] = useState(true);
  const [entitiesError, setEntitiesError] = useState<string | null>(null);

  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [detail, setDetail] = useState<EntityDetailOut | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // ---- Evidence Relationship View state ----
  const [relationships, setRelationships] = useState<RelationshipViewOut[]>([]);
  const [relTypeFilter, setRelTypeFilter] = useState("");
  const [relsLoading, setRelsLoading] = useState(false);
  const [relsError, setRelsError] = useState<string | null>(null);

  const loadEntities = useCallback(() => {
    setEntitiesLoading(true);
    setEntitiesError(null);
    apiService
      .listInvestigationEntities(investigationId, {
        entity_type: typeFilter || undefined,
        q: searchQ.trim() || undefined,
      })
      .then((rows) => {
        setEntities(rows);
        if (rows.length > 0 && !rows.some((r) => r.id === selectedEntityId)) {
          setSelectedEntityId(rows[0].id);
        } else if (rows.length === 0) {
          setSelectedEntityId(null);
          setDetail(null);
        }
      })
      .catch((e: Error) => setEntitiesError(e.message))
      .finally(() => setEntitiesLoading(false));
  }, [investigationId, typeFilter, searchQ, selectedEntityId]);

  useEffect(() => {
    loadEntities();
  }, [investigationId, typeFilter, searchQ]);

  useEffect(() => {
    if (!selectedEntityId) {
      setDetail(null);
      return;
    }
    setDetailLoading(true);
    apiService
      .getInvestigationEntityDetail(investigationId, selectedEntityId)
      .then(setDetail)
      .catch(() => setDetail(null))
      .finally(() => setDetailLoading(false));
  }, [investigationId, selectedEntityId]);

  const loadRelationships = useCallback(() => {
    setRelsLoading(true);
    setRelsError(null);
    apiService
      .listInvestigationRelationships(investigationId, {
        relationship_type: relTypeFilter || undefined,
      })
      .then(setRelationships)
      .catch((e: Error) => setRelsError(e.message))
      .finally(() => setRelsLoading(false));
  }, [investigationId, relTypeFilter]);

  useEffect(() => {
    if (subView === "relationships") {
      loadRelationships();
    }
  }, [subView, loadRelationships]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex rounded border border-base-700 overflow-hidden">
          <button
            onClick={() => setSubView("entities")}
            className={`px-3 py-1.5 text-xs ${
              subView === "entities" ? "bg-accent-blue/15 text-accent-cyan" : "text-slate-500 hover:text-slate-300"
            }`}
          >
            Entity Explorer
          </button>
          <button
            onClick={() => setSubView("relationships")}
            className={`px-3 py-1.5 text-xs ${
              subView === "relationships" ? "bg-accent-blue/15 text-accent-cyan" : "text-slate-500 hover:text-slate-300"
            }`}
          >
            Evidence Relationship View
          </button>
        </div>

        {subView === "entities" ? (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-600" />
              <input
                value={searchQ}
                onChange={(e) => setSearchQ(e.target.value)}
                placeholder="Filter entities..."
                className="bg-base-850 border border-base-700 text-xs text-slate-300 rounded pl-8 pr-3 py-1.5 focus:outline-none focus:border-accent-blue/50"
              />
            </div>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value as "" | EntityType)}
              className="bg-base-850 border border-base-700 text-xs text-slate-300 rounded px-2.5 py-1.5 focus:outline-none focus:border-accent-blue/50"
            >
              {ENTITY_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <select
              value={relTypeFilter}
              onChange={(e) => setRelTypeFilter(e.target.value)}
              className="bg-base-850 border border-base-700 text-xs text-slate-300 rounded px-2.5 py-1.5 focus:outline-none focus:border-accent-blue/50"
            >
              {REL_TYPES.map((rt) => (
                <option key={rt} value={rt}>
                  {rt ? rt : "All Relationships"}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {subView === "entities" && (
        <>
          {entitiesLoading ? (
            <LoadingState label="Loading entities" />
          ) : entitiesError ? (
            <ErrorState message={entitiesError} onRetry={loadEntities} />
          ) : entities.length === 0 ? (
            <EmptyState
              title="No entities extracted"
              description="Upload evidence files to extract users, hosts, processes, files, IPs, domains, and sessions."
            />
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="panel divide-y divide-base-800 max-h-[560px] overflow-y-auto">
                {entities.map((ent) => {
                  const active = ent.id === selectedEntityId;
                  return (
                    <button
                      key={ent.id}
                      onClick={() => setSelectedEntityId(ent.id)}
                      className={`w-full text-left px-3.5 py-2.5 transition-colors flex items-center justify-between gap-2 ${
                        active ? "bg-accent-blue/10 border-l-2 border-accent-cyan" : "hover:bg-base-800/40"
                      }`}
                    >
                      <div className="min-w-0">
                        <p className="text-[10px] uppercase tracking-wide text-slate-500">{ent.entity_type}</p>
                        <p className="text-xs text-slate-200 font-mono truncate" title={ent.name}>
                          {ent.name}
                        </p>
                        <p className="text-[11px] text-slate-500 mt-0.5">{ent.event_count} event(s)</p>
                      </div>
                      <SeverityBadge severity={ent.max_severity} />
                    </button>
                  );
                })}
              </div>

              <div className="panel p-4 lg:col-span-2 max-h-[560px] overflow-y-auto space-y-4">
                {detailLoading ? (
                  <LoadingState label="Loading entity profile" />
                ) : !detail ? (
                  <EmptyState title="Select an entity" description="Choose an entity on the left to inspect its provenance, relationships, and related events." />
                ) : (
                  <>
                    <div className="flex flex-wrap items-start justify-between gap-2 border-b border-base-700 pb-3">
                      <div>
                        <p className="text-[11px] uppercase tracking-wide text-slate-500">{detail.entity.entity_type}</p>
                        <h3 className="text-base font-semibold text-slate-100 font-mono break-all">{detail.entity.name}</h3>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className="text-xs font-mono text-slate-400 flex items-center gap-1">
                          <Shield size={12} className="text-accent-cyan" /> Risk {detail.entity.risk_score}
                        </span>
                        <SeverityBadge severity={detail.entity.max_severity} />
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-3 text-xs">
                      <div className="bg-base-900 border border-base-700 rounded p-2.5">
                        <p className="text-[11px] text-slate-500">First Seen</p>
                        <p className="text-slate-300 font-mono mt-0.5">{formatTs(detail.entity.first_seen)}</p>
                      </div>
                      <div className="bg-base-900 border border-base-700 rounded p-2.5">
                        <p className="text-[11px] text-slate-500">Last Seen</p>
                        <p className="text-slate-300 font-mono mt-0.5">{formatTs(detail.entity.last_seen)}</p>
                      </div>
                      <div className="bg-base-900 border border-base-700 rounded p-2.5">
                        <p className="text-[11px] text-slate-500">Evidence Files</p>
                        <p className="text-slate-300 font-mono mt-0.5 truncate" title={detail.provenance_files.join(", ")}>
                          {detail.provenance_files.join(", ") || "—"}
                        </p>
                      </div>
                    </div>

                    <div className="space-y-2">
                      <p className="text-xs uppercase tracking-wide text-slate-500">
                        Graph Relationships ({detail.relationships.length})
                      </p>
                      {detail.relationships.length === 0 ? (
                        <p className="text-xs text-slate-500">No relationships recorded for this entity.</p>
                      ) : (
                        <div className="space-y-1.5">
                          {detail.relationships.map((rel) => (
                            <div
                              key={rel.id}
                              className="bg-base-900 border border-base-700 rounded px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2"
                            >
                              <div className="font-mono text-slate-300 flex items-center gap-1.5">
                                <span>{rel.source_entity_name}</span>
                                <span className="text-accent-cyan">-[{rel.relationship_type}]-&gt;</span>
                                <span>{rel.target_entity_name}</span>
                              </div>
                              <div className="flex items-center gap-3 text-[11px] text-slate-500">
                                <span>conf {(rel.confidence * 100).toFixed(0)}%</span>
                                {rel.source_event_id && onOpenEvent && (
                                  <button
                                    onClick={() => onOpenEvent(rel.source_event_id as string)}
                                    className="text-accent-cyan hover:underline flex items-center gap-1"
                                  >
                                    <ExternalLink size={11} /> Event
                                  </button>
                                )}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="space-y-2">
                      <p className="text-xs uppercase tracking-wide text-slate-500">
                        Related Forensic Events ({detail.related_events.length})
                      </p>
                      {detail.related_events.length === 0 ? (
                        <p className="text-xs text-slate-500">No related events.</p>
                      ) : (
                        <div className="space-y-1.5">
                          {detail.related_events.map((ev) => (
                            <div key={ev.id} className="bg-base-900 border border-base-700 rounded p-2.5 text-xs space-y-1">
                              <div className="flex items-center justify-between">
                                <div className="flex items-center gap-2">
                                  <SeverityBadge severity={ev.severity} />
                                  <span className="font-mono text-slate-200">{ev.event_type || "event"}</span>
                                </div>
                                <span className="text-[11px] text-slate-500 font-mono">{formatTs(ev.timestamp)}</span>
                              </div>
                              {ev.command_line && <p className="text-[11px] font-mono text-slate-400 break-all">{ev.command_line}</p>}
                              {ev.file_path && <p className="text-[11px] font-mono text-slate-400 break-all">file: {ev.file_path}</p>}
                              {onOpenEvent && (
                                <button
                                  onClick={() => onOpenEvent(ev.id)}
                                  className="inline-flex items-center gap-1 text-[11px] text-accent-cyan hover:underline"
                                >
                                  <ExternalLink size={11} /> View Full Event
                                </button>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {subView === "relationships" && (
        <div className="panel p-4">
          {relsLoading ? (
            <LoadingState label="Loading evidence relationships" />
          ) : relsError ? (
            <ErrorState message={relsError} onRetry={loadRelationships} />
          ) : relationships.length === 0 ? (
            <EmptyState
              title="No relationships extracted"
              description="Ingest evidence to populate causal relationships between users, hosts, processes, files, and IPs."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-base-700 text-slate-500 uppercase text-[10px]">
                    <th className="py-2 pr-3">Source Entity</th>
                    <th className="py-2 px-3">Relationship</th>
                    <th className="py-2 px-3">Target Entity</th>
                    <th className="py-2 px-3">Timestamp</th>
                    <th className="py-2 px-3">Confidence</th>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 pl-3 text-right">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-base-800">
                  {relationships.map((r) => (
                    <tr key={r.id} className="hover:bg-base-800/30">
                      <td className="py-2.5 pr-3 font-mono text-slate-200">
                        <span className="text-[10px] uppercase text-slate-500 mr-1.5">{r.source_entity_type}</span>
                        {r.source_entity_name}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-accent-cyan whitespace-nowrap">
                        <span className="inline-flex items-center gap-1">
                          <GitCommit size={12} /> {r.relationship_type} <ArrowRight size={11} />
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-200">
                        <span className="text-[10px] uppercase text-slate-500 mr-1.5">{r.target_entity_type}</span>
                        {r.target_entity_name}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">{formatTs(r.timestamp)}</td>
                      <td className="py-2.5 px-3 font-mono text-slate-300">{(r.confidence * 100).toFixed(0)}%</td>
                      <td className="py-2.5 px-3 font-mono text-slate-400">{r.source || "—"}</td>
                      <td className="py-2.5 pl-3 text-right">
                        {r.source_event_id && onOpenEvent ? (
                          <button
                            onClick={() => onOpenEvent(r.source_event_id as string)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-base-700 text-slate-300 hover:border-accent-cyan/50"
                          >
                            <ExternalLink size={11} /> Event
                          </button>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
