"""
Retrieval ranking formulas (Phase 2.4). Pure functions, no I/O, no randomness, no learned weights.

Everything here is a RANKING SIGNAL used to order retrieved records. None of it is a probability,
a likelihood of compromise, or a confidence. The constants are documented heuristic priors, they are
NOT calibrated on real investigations, and they can be changed (``GraphScoringConfig`` /
``HybridWeights``) without touching any other code.

--------------------------------------------------------------------------------------------
1. Semantic component                                    semantic_score in [0, 1]
--------------------------------------------------------------------------------------------
    semantic_score = max(0, min(1, cosine_similarity))

Absolute, not batch-relative (no min-max over the candidate set): a record's semantic score does
not depend on which other records were retrieved. A record the semantic leg did NOT return (below
its ``min_score``, outside its candidate pool, or the leg unavailable) has semantic_score = 0.

--------------------------------------------------------------------------------------------
2. Graph component                                       graph_score in [0, 1]
--------------------------------------------------------------------------------------------
For ONE path from a query-matched seed entity to a record:

    path_score = match_quality * proximity * relationship_weight

    match_quality       how the query entity was resolved:
                          exact / case_insensitive / explicit  -> 1.0
                          process_stem ("powershell" -> powershell.exe) -> 0.8
    proximity           1 / (1 + path_length)
                          0 hops (event directly references the entity) -> 1.0
                          1 hop -> 0.5,  2 hops -> 0.333...,  3 hops -> 0.25
    relationship_weight a fixed prior by relationship type (RELATIONSHIP_TYPE_WEIGHTS) for the
                        relationship that evidences the record; 1.0 for a direct entity->event hit.
                        For a multi-hop path it is the weight of the FINAL relationship (the
                        record itself); path length is already priced in by ``proximity``.

When the same record is reached from several DIFFERENT query-matched entities (or by several
paths), fusion keeps the best path_score and adds a bonus per additional distinct seed:

    graph_score = min(1, best_path_score + multi_seed_bonus * (distinct_seeds - 1))

A record that connects two things the analyst named is more relevant than one connected to a single
named thing. A second path from the SAME seed adds no bonus (it is the same query evidence).

--------------------------------------------------------------------------------------------
3. Metadata relevance                                     metadata_relevance in [0, w_m]
--------------------------------------------------------------------------------------------
    metadata_relevance = metadata_weight * severity_factor(event.severity)

    critical 1.0 | high 0.75 | medium 0.5 | low 0.25 | informational (or unknown) 0.0

The severity is Phase 1's rule-based triage output. It is a prioritisation heuristic, so it is a
small tie-breaking term by default (weight 0.1) and never a way for an unrelated record to outrank
a relevant one. Event relevance lives ONLY here (it is deliberately not also in the graph score).

--------------------------------------------------------------------------------------------
4. Hybrid score                                          hybrid_score in [0, 1]
--------------------------------------------------------------------------------------------
    hybrid_score = semantic_weight * semantic_score
                 + graph_weight    * graph_score
                 + metadata_relevance

    weights >= 0 and semantic_weight + graph_weight + metadata_weight == 1  (validated)

Ties are broken deterministically: found-by-both-legs first, then higher semantic score, higher
graph score, earlier event time, then (source_type, source_id).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.core.config import Settings, get_settings

# Fixed priors: how much a relationship type, by itself, says that an event is forensically
# interesting to a query about one of its endpoints. NOT learned; documented heuristics.
RELATIONSHIP_TYPE_WEIGHTS: dict[str, float] = {
    "spawned": 1.0,        # parent -> child process: execution lineage
    "executed": 1.0,       # host -> process
    "connected_to": 0.9,   # process -> ip/domain, ip -> host: network activity
    "created": 0.9,        # process -> file
    "has_hash": 0.8,       # file/process -> hash: identity of an artifact
    "logged_into": 0.7,    # user -> host
    "has_session": 0.5,    # user -> session (bookkeeping)
    "session_on_host": 0.5,
}
DEFAULT_RELATIONSHIP_WEIGHT = 0.6  # a type this table does not know about

MATCH_QUALITY: dict[str, float] = {
    "exact": 1.0,
    "case_insensitive": 1.0,  # identity for user/host/process/domain/hash entities IS case-insensitive
    "explicit": 1.0,          # the caller named the entity id
    "process_stem": 0.8,      # "powershell" matched powershell.exe
}

SEVERITY_FACTOR: dict[str, float] = {
    "critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "informational": 0.0,
}

MULTI_SEED_BONUS = 0.25


@dataclass(frozen=True)
class GraphScoringConfig:
    relationship_weights: dict[str, float] = field(default_factory=lambda: dict(RELATIONSHIP_TYPE_WEIGHTS))
    default_relationship_weight: float = DEFAULT_RELATIONSHIP_WEIGHT
    match_quality: dict[str, float] = field(default_factory=lambda: dict(MATCH_QUALITY))
    multi_seed_bonus: float = MULTI_SEED_BONUS

    def __post_init__(self):
        values = [*self.relationship_weights.values(), self.default_relationship_weight, *self.match_quality.values()]
        if any(not 0.0 <= v <= 1.0 for v in values):
            raise ValueError("graph scoring weights must be in [0, 1]")
        if not 0.0 <= self.multi_seed_bonus <= 1.0:
            raise ValueError("multi_seed_bonus must be in [0, 1]")


@dataclass(frozen=True)
class HybridWeights:
    semantic: float
    graph: float
    metadata: float

    def __post_init__(self):
        if min(self.semantic, self.graph, self.metadata) < 0:
            raise ValueError("hybrid weights must be >= 0")
        if abs(self.semantic + self.graph + self.metadata - 1.0) > 1e-6:
            raise ValueError("hybrid weights must sum to 1.0")

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> "HybridWeights":
        s = settings or get_settings()
        return cls(s.hybrid_semantic_weight, s.hybrid_graph_weight, s.hybrid_metadata_weight)


FORMULA = (
    "hybrid_score = semantic_weight*semantic_score + graph_weight*graph_score + metadata_weight*severity_factor; "
    "semantic_score = clamp(cosine, 0, 1); "
    "graph_score = min(1, best(match_quality*proximity*relationship_weight) + multi_seed_bonus*(distinct_seeds-1)), "
    "proximity = 1/(1+path_length); "
    "severity_factor: critical 1, high .75, medium .5, low .25, informational 0"
)
SCORE_NOTE = (
    "A retrieval ranking score used to order records. It is NOT a probability or a confidence, and the "
    "default weights/priors are uncalibrated."
)


# --------------------------------------------------------------------------- #
def semantic_component(cosine: float | None) -> float:
    if cosine is None:
        return 0.0
    return max(0.0, min(1.0, float(cosine)))


def proximity(path_length: int) -> float:
    if path_length < 0:
        raise ValueError("path_length must be >= 0")
    return 1.0 / (1.0 + path_length)


def relationship_weight(relationship_type: str | None, cfg: GraphScoringConfig) -> float:
    """1.0 for a direct entity->event hit (no relationship), else the prior for the relationship type."""
    if relationship_type is None:
        return 1.0
    return cfg.relationship_weights.get(relationship_type, cfg.default_relationship_weight)


def graph_path_score(
    match_method: str, path_length: int, relationship_type: str | None, cfg: GraphScoringConfig
) -> tuple[float, float, float, float]:
    """-> (path_score, match_quality, proximity, relationship_weight)."""
    mq = cfg.match_quality[match_method]
    prox = proximity(path_length)
    rw = relationship_weight(relationship_type, cfg)
    return mq * prox * rw, mq, prox, rw


def fuse_graph_score(best_path_score: float, distinct_seeds: int, cfg: GraphScoringConfig) -> float:
    if distinct_seeds < 1:
        raise ValueError("distinct_seeds must be >= 1")
    return min(1.0, best_path_score + cfg.multi_seed_bonus * (distinct_seeds - 1))


def severity_factor(severity: str | None) -> float:
    return SEVERITY_FACTOR.get(severity or "", 0.0)


def metadata_relevance(severity: str | None, weights: HybridWeights) -> float:
    return weights.metadata * severity_factor(severity)


def hybrid_score(semantic_score: float, graph_score: float, metadata_rel: float, weights: HybridWeights) -> float:
    return weights.semantic * semantic_score + weights.graph * graph_score + metadata_rel
