# TRACE: A Verifiable Graph-Augmented Multi-Agent Framework for Evidence-Centric Cyber Forensic Investigation

*An Agentic Graph-Based Framework for Unified Security Investigation*  
Authors / Affiliation (Pre-Submission Draft — See Repository [19] for Implementation & Benchmarks)

---

**Abstract—** Digital forensics and incident response (DFIR) across heterogeneous endpoint, authentication, and network telemetry is critical for reconstructing multi-stage cyber intrusions. Within automated security operations, graph-augmented retrieval and large language model (LLM) agents increasingly support investigators by linking disparate artifacts across hosts, processes, users, and external infrastructure. More specifically, verifiable evidence-centric multi-agent investigation seeks to guarantee that every reconstructed attack claim remains strictly anchored to immutable source records and symbolic security constraints. Existing investigative approaches rely on rule-based Security Information and Event Management (SIEM) triage, standalone dense vector Retrieval-Augmented Generation (RAG), CTI-focused dual-retrieval systems such as *chatAPT*, pre-deployment or runtime agent guardrails such as *Agent Audit* and policy-DSL analyzers, or unverified LLM multi-agent workflows. These approaches suffer critical limitations: isolated rules miss multi-hop causal chains; pure vector RAG fragments chronological entity lineage across logs; static and runtime agent guards do not reconstruct or verify post-incident forensic evidence; and unverified GraphRAG/multi-agent pipelines emit plausible hypotheses lacking SHA-256 provenance, contradiction checks, or grounded completeness metrics. To resolve these gaps, this paper presents TRACE, an operational digital forensic framework combining SHA-256 chain-of-custody ingestion, deterministic knowledge graph extraction, `BAAI/bge-small-en-v1.5` FAISS hybrid GraphRAG retrieval, a controlled five-agent state-machine orchestrator, and a Z3 Satisfiability Modulo Theories (SMT) symbolic verifier paired with transparent forensic triage scoring and human analyst disposition. Evaluated across four synthetic multi-format forensic cases totaling 363 normalized events (79 ground-truth attack events and 284 benign background records) over three warm repetitions, TRACE improves macro attack recall from 0.8111 (rule triage), 0.6694 (vector RAG), and 0.5675 (hybrid GraphRAG) to 1.0000, expands macro evidence coverage from 0.1612–0.3304 to 0.9410, and raises both formal claim verification rate and six-part grounded explanation completeness from 0.0000 across all existing baselines to 0.8750 micro (35/40 `SUPPORTED`; 0.8708 macro across cases) and 1.0000 per finding in 840.3 ms mean execution time, while isolating 1 `PARTIALLY_SUPPORTED`, 3 `UNSUPPORTED`, and 1 `CONTRADICTED` claim.

**Index Terms—** Digital forensics, GraphRAG, multi-agent orchestration, formal verification, Z3 SMT solver, knowledge graph, provenance, MITRE ATT&CK.

---

## I. INTRODUCTION

### A. Background and Motivation
Modern enterprise intrusions increasingly rely on living-off-the-land (LotL) techniques abusing built-in OS tools (`wmic`, `netsh`, PowerShell, and proxy relays) to evade perimeter signatures [18], alongside multi-stage endpoint campaigns chaining Office macro execution, encoded scripting, and external command-and-control (C2) staging [1]. Because legitimate administrative binaries also execute during benign operations, isolated indicator alerts often fail to establish end-to-end process lineage, user sessions, and temporal sequences.

To scale analysis, recent security research pairs Knowledge Graphs (KGs) with Retrieval-Augmented Generation (GraphRAG) [4], [5] and tool-using LLM agents [12], [13]. However, unconstrained agentic workflows introduce prompt-injection vulnerabilities, unsupported inferences, and ungrounded attributions [2], [3], [10], [14]. In digital forensics, presenting an unverified hypothesis as established fact undermines incident scoping, legal defensibility, and containment decisions.

### B. Problem Statement
Existing investigative and agent-security systems fail along four concrete boundaries:
1. **Single-event rule triage** evaluates isolated normalized records without cross-artifact causal linking.
2. **Dense vector RAG** retrieves semantically similar log snippets [16], [17] but loses multi-hop entity chains and corpus-wide aggregation [1].
3. **Existing agent security & CTI systems** target adjacent lifecycle phases—static source/MCP scanning (*Agent Audit* [2]), live tool-call gating (Balunović et al. [3]), or public CTI threat hunting (*chatAPT* [1])—rather than post-incident multi-format forensic telemetry verified with symbolic rules.
4. **Unverified multi-agent GraphRAG** achieves broad recall but lacks formal verification (`0.0000`), structured explanation completeness (`0.0000`), and automated contradiction detection.

The core research question addressed by TRACE is whether every significant forensic finding generated by multi-agent GraphRAG can be deterministically decomposed into structured claims, anchored to SHA-256 raw evidence provenance, checked for logical satisfiability against narrowed multi-precondition security rules via Z3 [15], and evaluated transparently against existing baseline architectures.

### C. Objectives and Contributions
- **Custody-Preserving Multi-Format Ingestion:** Immutable SHA-256 raw artifact storage, strict adapters (`.json`, `.jsonl`, `.csv`, `.xml` with XXE blocking, `.evtx`, `.log`), and per-record rejection tracking.
- **Deterministic Provenance Graph & Hybrid GraphRAG:** Extraction of 9 entity types and 8 directed relationship types into a Neo4j/NetworkX backend fused with `BAAI/bge-small-en-v1.5` [17] FAISS retrieval [16] via an explicit convex ranking formula.
- **Controlled Multi-Agent State Machine:** Five specialized agents (Evidence, Timeline, Threat Analysis, Graph Investigation, and MITRE ATT&CK) restricted to seven logged read-only tools with early halting on insufficient evidence.
- **Tightened Z3 Verification & Complete Matrix Benchmarking:** Structured claim triples checked by Z3 across five verification states using tightened protocol/threshold/write-action semantics (mapped to MITRE ATT&CK [19]), transparent 0–100 Forensic Triage Risk Scoring, six-part structured explainability, and complete `4 cases × 5 baselines` comparative telemetry with reproducibility artifacts.

---

## II. RELATED WORK & COMPARISON WITH EXISTING SYSTEMS

### A. Static & Runtime Agent Security Analyzers
Zhang et al. proposed *Agent Audit* [2], combining AST taint tracking, secret entropy checks, and MCP configuration parsing across 57 rules mapped to the OWASP Agentic Security Initiative Top 10 [14] (`95.24%` recall, `86.96%` precision on Agent-Vuln-Bench vs `23.8%` for Semgrep and `29.7%` for Bandit). Agent Audit secures Python agent code prior to deployment, whereas TRACE analyzes post-incident host/network forensic logs after an intrusion.

Balunović et al. [3] demonstrated that neural prompt-injection detectors fail against adaptive bypasses and introduced a runtime formal security analyzer grounded in Information Flow Analysis [11]. Their policy DSL checks ordered `(source) -> (sink)` predicates over live tool-call traces (`read_email` → `execute_code`, `gsheets_read` → `send_slack_message`) before execution. TRACE adopts this formal predicate verification principle but applies Z3 SMT solving [15] retrospectively to verify agent *forensic claims* against persisted telemetry and graph relationships rather than gating live outbound APIs.

### B. Cyber Intelligence GraphRAG Systems
Microsoft's GraphRAG [4] captures global entity networks over text corpora, while Xiang et al. [5] showed that graph sparseness can degrade retrieval below dense RAG when entities fail to align. Extending LightRAG with CTINexus extraction [6], a 33-type MALOnt ontology [7], TaHiTI hunting loops [8], and DeTT&CT profiles [9], Heald introduced *chatAPT* [1] (Neo4j + Qdrant + OpenAI `gpt-4o-mini`), populating 102K entities and 459K relationships from 980 public CTI sources. Across five organizational scenarios scored by a blinded 10-SME Hypothesis Utility Score (HUS) rubric, *chatAPT* outperformed non-RAG LLM baselines (`24.3` vs `22.1` mean HUS, preferred `56%` vs `32%`) when dense CTI existed, yet risked authoritative-sounding hypotheses where graph coverage was thin.

### C. Capability Comparison Against Existing Systems
Table I contrasts TRACE directly against existing security, threat-hunting, and investigative architectures reported in the literature and implemented baselines.

#### TABLE I. Capability Comparison Between Existing Systems and TRACE

| System / Baseline | Primary Scope | Custody & Rejection Audit | Graph + Vector Hybrid RAG | Multi-Agent State Machine | Symbolic Verification & Contradictions | Structured Explainability (6-Part) |
|---|---|---|---|---|---|---|
| **Rule-Based SIEM Triage** | Isolated normalized events | Partial (rule match) | No | No | No (`0.000` verif.) | No (`0.000` compl.) |
| **Standalone Vector RAG** [16], [17] | Unstructured semantic chunks | No | Vector only | No | No (`0.000` verif.) | No (`0.000` compl.) |
| **Agent Audit** (Zhang et al. [2]) | Pre-deployment Python/MCP code | Code/SARIF lines | No (AST + regex) | No (parallel scanners) | Static taint heuristics | Confidence tiers only |
| **Formal Guardrails** (Balunović et al. [3]) | Live agent tool-call trace gating | Execution trace log | No | Sequential trace check | Policy DSL over tool flow | Violation error message |
| **chatAPT** (Heald [1]) | CTI reports & proactive hunting | Document deduplication | Yes (LightRAG: Neo4j + Qdrant) | 2-agent hunt loop (8 tools) | Claim lookup (`fact_check` KG) | Hypothesis JSON + manual SME rubric |
| **Unverified Multi-Agent GraphRAG** [4], [13] | Post-incident forensic logs | Yes (SHA-256) | Yes (FAISS + KG) | Yes (5 agents) | No (`0.000` verif.) | Evidence IDs only (`0.000` compl.) |
| **TRACE (Proposed)** | **Post-incident multi-format forensics** | **SHA-256 + per-record rejection log** | **Yes (FAISS + Neo4j/NX convex fusion)** | **Yes (5-agent state machine, 7 tools)** | **Yes (Z3 SMT 9 rules, 5 verdicts, contradictions)** | **Yes (`1.000` completeness + Triage Risk Score)** |

---

## III. SYSTEM ARCHITECTURE AND METHODOLOGY

### A. Overall System Architecture
TRACE comprises 117 Python backend files built on FastAPI and SQLAlchemy, paired with 49 TypeScript/React frontend files (public repository `https://github.com/gowri018/VeriTrace`, base commit `389e0fa957613ddcf68294f9ca577fcb7aba13bb`, benchmark suite in `backend/scripts/run_paper_benchmark.py`). As illustrated in Fig. 1, processing advances through four decoupled stages: (1) custody-preserving acquisition and deterministic triage, (2) deterministic knowledge graph extraction and FAISS vector indexing with hybrid retrieval, (3) state-machine multi-agent investigation, and (4) claim extraction, Z3 SMT verification, explainability generation, and analyst disposition.

- **Fig. 1:** [trace_architecture.png](file:///c:/Users/sraja/Downloads/repo/docs/trace_architecture.png) — *Four-stage modular architecture of the TRACE framework.*

### B. Acquisition, Normalization, and Initial Triage
Uploaded artifacts undergo extension, MIME, and bounded-size validation, followed by SHA-256 hashing and immutable raw storage separate from normalized records (noting that SHA-256 proves byte integrity post-acquisition, not prior source authenticity). Malformed lines and unsupported binaries (`.pcap`, `.exe`) are explicitly recorded as rejected rather than executed or silently dropped. Accepted events $e$ are normalized into a canonical schema and assigned an initial prioritization heuristic over an 8-rule versioned registry $\mathcal{R}_{\text{triage}}$ (weights: encoded command 35, remote download 30, Office macro dropper 30, LOLBin execution 25, login failure burst 25, C2 port 20, external IP 15, single login failure 10):

$$S_{\text{init}}(e) = \min\!\left(100,\; \sum_{r \in \mathcal{R}_{\text{triage}}} w_r \cdot \mathbb{I}[r(e)]\right) \tag{1}$$

Scores map deterministically to severity tiers (`critical` ≥ 70, `high` ≥ 45, `medium` ≥ 20, `low` > 0, `informational` = 0).

### C. Knowledge Graph and Hybrid GraphRAG Retrieval
Unlike LLM-dependent graph construction pipelines [1], [6], TRACE deterministically extracts 9 entity types (`USER`, `HOST`, `PROCESS`, `FILE`, `IP_ADDRESS`, `DOMAIN`, `HASH`, `SESSION`, `EVENT`) and 8 provenance-tagged relationship types (`logged_into`, `executed`, `spawned`, `created`, `connected_to`, `downloaded`, `modified`, and identity/session links) into a dual Neo4j / SQLAlchemy+NetworkX abstraction. Event and relationship summaries are embedded locally using `BAAI/bge-small-en-v1.5` (384-d) [17] into per-investigation FAISS `IndexIDMap2(IndexFlatIP)` indexes [16] with SHA-256 drift verification.

During retrieval, the graph leg resolves query seed entities $u$ and scores candidate paths by hop length $h$ and relationship prior $w_{\text{rel}}(r) \in [0.5, 1.0]$:

$$p(u, r) = q_{\text{match}}(u) \cdot \frac{1}{1 + h} \cdot w_{\text{rel}}(r) \tag{2}$$

where $q_{\text{match}}(u) = 1.0$ for exact/case-insensitive matches and $0.8$ for process stem matches. Multiple distinct matched seeds $\mathcal{S}(x)$ converging on candidate $x$ receive bonus $\beta = 0.25$:

$$g(x) = \min\!\left(1,\; \max_{(u,r) \in \mathcal{P}(x)} p(u, r) + \beta \cdot \big(|\mathcal{S}(x)| - 1\big)\right) \tag{3}$$

Semantic similarity and graph relevance combine with triage severity factor $f_{\text{sev}}(x) \in \{1.0, 0.75, 0.5, 0.25, 0.0\}$ using convex weights ($\alpha_s = 0.5$, $\alpha_g = 0.4$, $\alpha_m = 0.1$):

$$H(x) = \alpha_s \cdot \operatorname{clip}(\cos(\mathbf{q}, \mathbf{d}_x), 0, 1) + \alpha_g \cdot g(x) + \alpha_m \cdot f_{\text{sev}}(x) \tag{4}$$

### D. Controlled Multi-Agent State Machine
Instead of unconstrained conversational loops [13], TRACE enforces a deterministic state machine (inspired by [12]): *Evidence Agent* → [conditional gate] → *Timeline Agent* → *Threat Analysis Agent* → *Graph Investigation Agent* → *MITRE ATT&CK Agent*. Downstream speculative agents are skipped whenever the Evidence Agent finds insufficient support. All agents interact strictly through seven logged, read-only tools (`search_evidence`, `search_graph`, `get_entity`, `get_related_events`, `get_timeline`, `get_attack_paths`, `get_mitre_technique`).

### E. Formal Z3 Verification, Tightened Semantics, Explainability, and Triage Scoring
`ClaimExtractor` decomposes each candidate finding into structured triples (`claim_id`, `subject`, `predicate`, `object`, `timestamp_range`, `evidence_ids`) mapped to 9 formal rules $R_k$ (Table II). `EvidenceChecker` resolves cited events back to SHA-256 evidence files, checks narrowed domain preconditions implemented directly in `verification/rules.py` and `verification/evidence_checker.py`, and flags explicit contradictions (e.g., asserting credential dumping absent matching Mimikatz/LSASS telemetry, or asserting external web C2 where only internal RFC 1918 addresses appear).

Specifically, to prevent weak over-attribution [19]: `R-C2-NET-001` (`T1071.001`) requires `has_web_protocol_indicator` (HTTP/HTTPS protocol, web ports `80/443/8080/8443`, or HTTP/S URIs/methods) alongside a public destination and `connected_to` edge; `R-PERSIST-001` (`T1547.001`) requires `has_persistence_write_action` (file creation/modification, registry-set event, or `created`/`modified` edge on a startup/Run-key path); and `R-AUTH-FAIL-001` (`T1110`) requires `has_failed_login_burst` ($\ge 5$ failed authentication events within a $\le 15$-minute / $900\text{ s}$ window or explicit burst telemetry).

`Z3SymbolicVerifier` encodes required preconditions $\mathcal{C}_k$ and contradiction flag $\chi(c)$ into `z3.Solver()` [15]:

$$\Phi_{\text{rule}}(c) \;\Longleftrightarrow\; \left(\bigwedge_{p \in \mathcal{C}_k} p(c)\right) \wedge \neg \chi(c) \tag{5}$$

**Verification Scope:** Z3 checks logical satisfiability of predicates extracted from persisted logs; it trusts custody-hashed input logs and establishes internal rule consistency rather than proving real-world compromise. Each claim receives one of five mutually exclusive verdicts: `SUPPORTED` (`VERIFIED`), `PARTIALLY_SUPPORTED` (`WARNING`), `UNSUPPORTED` (`UNVERIFIED`), `CONTRADICTED` (`CONTRADICTED`), or `INSUFFICIENT_EVIDENCE`.

Every verified finding emits a six-part grounded explanation (`what_happened`, `why_believed`, `supporting_evidence`, `connecting_relationships`, `verifying_rules`, `uncertainties`) and a non-statistically-calibrated *Forensic Triage Risk Score* (0–100):

$$R_{\text{triage}}(c) = \operatorname{clip}\!\Big(B_{\text{sev}} + \min(20, 5N_e) + \min(15, 5N_r) + \min(10, 5N_m) + B_{\text{ver}} + \operatorname{round}(8\gamma) + 5\mathbb{I}_\tau - 5M_{\text{miss}} - 15K_{\text{contra}},\; 0,\; 100\Big) \tag{6}$$

with severity base $B_{\text{sev}} \in \{35, 25, 15, 8, 0\}$, supporting events $N_e$, verified relationships $N_r$, MITRE techniques $N_m$, verification adjustment $B_{\text{ver}} \in \{+12, +4, 0, -20\}$, confidence $\gamma \in [0, 1]$, temporal correlation indicator $\mathbb{I}_\tau$, missing preconditions $M_{\text{miss}}$, and contradictions $K_{\text{contra}}$.

#### TABLE II. Tightened Formal Z3 Cybersecurity Verification Rules Implemented in TRACE

| Rule ID | Required Preconditions (Conjunction) | MITRE [19] |
|---|---|---|
| `R-MACRO-PS-001` | Events, SHA-256 prov., Office parent, `spawned` edge | `T1204.002` |
| `R-PS-ENC-001` | Events, SHA-256 prov., PowerShell proc, encoded flag | `T1059.001` |
| `R-C2-NET-001` | Events, SHA-256 prov., external IP/URL, HTTP/S (`has_web_protocol_indicator`), `connected_to` | `T1071.001` |
| `R-DL-STAGE-001` | Events, SHA-256 prov., download marker, target file | `T1105` |
| `R-CRED-001` | Events, SHA-256 prov., credential tool indicator, `executed` edge | `T1003` |
| `R-PERSIST-001` | Events, SHA-256 prov., autostart/Run path, explicit write/reg action (`has_persistence_write_action`) | `T1547.001` |
| `R-AUTH-FAIL-001` | Events, SHA-256 prov., ≥ 5 failed auth events within 900 s (`has_failed_login_burst`) | `T1110` |
| `R-CHAIN-001` | Events, SHA-256 prov., ≥ 2 ordered events, ≥ 2 graph edges | Multi-stage |
| `R-OBS-001` | Supporting events & valid SHA-256 provenance | Observation |

---

## IV. EXPERIMENTAL SETUP AND EVALUATION METHODOLOGY

### A. Synthetic Benchmark Datasets, Ground Truth, and Hardware Environment
To avoid fabricated numbers while maintaining reproducible control, we evaluated TRACE via `backend/scripts/run_paper_benchmark.py` on an Intel Core i7-1360P (16 threads, Windows 11 `10.0.26200`, Python 3.12.7) locally on CPU (`HF_HUB_OFFLINE=1`, deterministic agent mode, `0` external LLM network calls) using cached `BAAI/bge-small-en-v1.5` (384-d) and FAISS `IndexFlatIP`. All four datasets (`CASE-2026-001`..`004`, Table III) are **author-constructed synthetic multi-format scenarios** (not real enterprise captures) mixing pre-attack benign background telemetry with time-bounded multi-stage attack windows (`attack_start` thresholds fixed prior to evaluation: `2026-04-02T09:14:00Z`, `2026-04-05T02:10:00Z`, `2026-04-08T18:55:00Z`, and `2026-04-09T03:20:00Z`), yielding binary ground-truth sets $G$ (`79` attack events, `284` benign records). Case 3 embeds one corrupted JSON line in `workstation_edr.jsonl` to test non-silent rejection.

#### TABLE III. Synthetic Benchmark Inventory & One-Time Ingestion / Indexing Telemetry

| Case ID | Scenario, Query & Attack Window Start (`attack_start`) | Events (Atk / Noise) | Rej. | Ent / Edg | Vec | Ingest (ms) | Index (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| `CASE-2026-001` | Phishing Macro & C2 (`proxy_egress.csv`, `sysmon_endpoint.xml`, `windows_security.jsonl`; $\ge$ `09:14Z`) | 101 (17 / 84) | 0 | 113 / 157 | 258 | 754 | 10,242 |
| `CASE-2026-002` | Spray, Mimikatz & Lateral (`lateral_movement.json`, `security_auth_spray.log`, `sysmon_host_app04.xml`; $\ge$ `02:10Z`) | 85 (25 / 60) | 0 | 55 / 73 | 158 | 484 | 5,841 |
| `CASE-2026-003` | Insider Staging & Exfil (`cloud_proxy.csv`, `host_usb_file_audit.log`, `workstation_edr.jsonl`; $\ge$ `18:55Z`) | 85 (13 / 72) | 1 | 56 / 78 | 163 | 587 | 5,255 |
| `CASE-2026-004` | Linux SSH & Webshell (`apache_waf_egress.csv`, `auth_ssh.log`, `linux_auditd_events.json`; $\ge$ `03:20Z`) | 92 (24 / 68) | 0 | 32 / 44 | 136 | 202 | 2,806 |
| **Total** | **12 Multi-Format Forensic Files Across 4 Cases** | **363 (79 / 284)** | **1** | **256 / 352** | **715** | **2,027** | **24,144** |

### B. Metrics, Aggregation Rules, and Timing Isolation
Cold model load/warm-up (`embedder_warmup_ms = 26,080 ms`) was executed once before timing loops, separate from ingestion (`2,027 ms`), FAISS index construction (`24,144 ms`), and **3 warm evaluation repetitions** across all 5 baselines ($k = 15$ cutoff, $N_q = 1$ primary investigation query per case). Note on **MRR**: because only one query per case was executed and rank-1 contained an attack event in every run (`MRR = 1.0000`), single-query MRR is statistically uninformative for ranking quality and is therefore excluded from primary comparative claims; `Recall@15` and full detection/grounding metrics are reported instead.

From `evaluation/metrics.py`, exact metric definitions and aggregation conventions are:
- **Detection ($P, R, F_1$) & `Recall@15`:** Computed per case on predicted/cited events $P$ vs ground truth $G$ (`top_k = 15` cutoff for `R@15`). Macro rows report the unweighted arithmetic mean of per-case values across $C = 4$ cases (hence macro $F_1$ equals $\frac{1}{4}\sum_c F_{1,c}$, not $2\bar{P}\bar{R}/(\bar{P}+\bar{R})$).
- **Evidence Coverage ($\text{Cov}$):** Defined as $|\text{unique retrieved or cited event IDs}| / |\text{total normalized events in case}|$ (unit = event). Contextual benign events cited alongside attack events in agent neighborhoods (e.g., baseline account logons) count toward $\text{Cov}$ and correspondingly lower raw set-level precision.
- **Verification & Explainability:** Micro verification rate pools across all claims ($\sum \text{SUPPORTED} / \sum \text{claims}$), whereas macro verification rate averages the 4 case rates. **Traceability** (`claims_with_provenance / total_claims`) aggregates at the *claim* level (unit = claim), and **Explanation Completeness** averages the fraction of populated keys among the 6 required explanation fields across verified *findings* (unit = finding).

---

## V. RESULTS AND DISCUSSION

### A. Complete Per-Case and Per-Method Empirical Matrix
Table IV publishes the complete `4 cases × 5 methods` matrix (`20` runs, averaged over `3` warm repetitions with latency $\text{mean} \pm \text{SD}$), alongside the unweighted macro average (`4 cases`) and micro claim totals. Fig. 2 illustrates the macro gains and trade-offs.

#### TABLE IV. Complete Per-Case & Macro-Average Comparison: Existing Baselines vs. TRACE (`3` Warm Repetitions, $k=15$)

| Case / Group | Method | Prec. | Rec. | F1 | R@15 | Evid. Cov. | Verif. Rate | Unsup. Rate | Trace / Expl. | Time (ms ± SD) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `CASE-001` | Rule Triage | 0.2889 | 0.7647 | 0.4194 | 0.4706 | 0.4455 | 0.0000 | 0.0000 | 0.00 / 0.00 | 0.0 ± 0.0 |
| `CASE-001` | Vector RAG | 0.6923 | 0.5294 | 0.6000 | 0.5294 | 0.1287 | 0.0000 | 0.0000 | 0.00 / 0.00 | 120.0 ± 9.3 |
| `CASE-001` | Hybrid GraphRAG | 1.0000 | 0.8235 | 0.9032 | 0.8235 | 0.1386 | 0.0000 | 0.0000 | 0.00 / 0.00 | 668.3 ± 193.5 |
| `CASE-001` | Multi-Agent (Unv.) | 0.1789 | 1.0000 | 0.3036 | 0.4706 | 0.9406 | 0.0000 | 0.0000 | 1.00 / 0.00 | 1030.0 ± 188.7 |
| `CASE-001` | **TRACE Verified** | **0.1789** | **1.0000** | **0.3036** | **0.4706** | **0.9406** | **0.9167** | **0.0000** | **1.00 / 1.00** | **1227.3 ± 66.6** |
| `CASE-002` | Rule Triage | 1.0000 | 0.8000 | 0.8889 | 0.6000 | 0.2353 | 0.0000 | 0.0000 | 0.00 / 0.00 | 0.0 ± 0.0 |
| `CASE-002` | Vector RAG | 1.0000 | 0.6000 | 0.7500 | 0.6000 | 0.1765 | 0.0000 | 0.0000 | 0.00 / 0.00 | 93.0 ± 4.1 |
| `CASE-002` | Hybrid GraphRAG | 0.7333 | 0.4400 | 0.5500 | 0.4400 | 0.1765 | 0.0000 | 0.0000 | 0.00 / 0.00 | 374.3 ± 11.1 |
| `CASE-002` | Multi-Agent (Unv.) | 0.2941 | 1.0000 | 0.4545 | 0.5600 | 1.0000 | 0.0000 | 0.0000 | 1.00 / 0.00 | 675.3 ± 37.2 |
| `CASE-002` | **TRACE Verified** | **0.2941** | **1.0000** | **0.4545** | **0.5600** | **1.0000** | **0.8333** | **0.1667** | **1.00 / 1.00** | **993.7 ± 91.1** |
| `CASE-003` | Rule Triage | 0.3056 | 0.8462 | 0.4490 | 0.8462 | 0.4235 | 0.0000 | 0.0000 | 0.00 / 0.00 | 0.0 ± 0.0 |
| `CASE-003` | Vector RAG | 0.8000 | 0.9231 | 0.8571 | 0.9231 | 0.1765 | 0.0000 | 0.0000 | 0.00 / 0.00 | 81.7 ± 58.2 |
| `CASE-003` | Hybrid GraphRAG | 0.8000 | 0.9231 | 0.8571 | 0.9231 | 0.1765 | 0.0000 | 0.0000 | 0.00 / 0.00 | 316.7 ± 120.1 |
| `CASE-003` | Multi-Agent (Unv.) | 0.1857 | 1.0000 | 0.3133 | 0.6923 | 0.8235 | 0.0000 | 0.0000 | 1.00 / 0.00 | 598.7 ± 343.8 |
| `CASE-003` | **TRACE Verified** | **0.1857** | **1.0000** | **0.3133** | **0.6923** | **0.8235** | **0.8333** | **0.1667** | **1.00 / 1.00** | **575.3 ± 151.6** |
| `CASE-004` | Rule Triage | 1.0000 | 0.8333 | 0.9091 | 0.6250 | 0.2174 | 0.0000 | 0.0000 | 0.00 / 0.00 | 0.0 ± 0.0 |
| `CASE-004` | Vector RAG | 1.0000 | 0.6250 | 0.7692 | 0.6250 | 0.1630 | 0.0000 | 0.0000 | 0.00 / 0.00 | 41.0 ± 2.9 |
| `CASE-004` | Hybrid GraphRAG | 0.1333 | 0.0833 | 0.1026 | 0.0833 | 0.1630 | 0.0000 | 0.0000 | 0.00 / 0.00 | 171.3 ± 16.0 |
| `CASE-004` | Multi-Agent (Unv.) | 0.2609 | 1.0000 | 0.4138 | 0.6250 | 1.0000 | 0.0000 | 0.0000 | 1.00 / 0.00 | 261.7 ± 19.8 |
| `CASE-004` | **TRACE Verified** | **0.2609** | **1.0000** | **0.4138** | **0.6250** | **1.0000** | **0.9000** | **0.1000** | **1.00 / 1.00** | **565.0 ± 213.4** |
| **Macro Avg** | Baseline 1: Rule Triage | 0.6486 | 0.8111 | 0.6666 | 0.6354 | 0.3304 | 0.0000 | 0.0000 | 0.00 / 0.00 | 0.0 |
| **Macro Avg** | Baseline 2: Vector RAG | 0.8731 | 0.6694 | 0.7441 | 0.6694 | 0.1612 | 0.0000 | 0.0000 | 0.00 / 0.00 | 83.9 |
| **Macro Avg** | Baseline 3: Hybrid GraphRAG | 0.6666 | 0.5675 | 0.6032 | 0.5675 | 0.1636 | 0.0000 | 0.0000 | 0.00 / 0.00 | 382.6 |
| **Macro Avg** | Baseline 4: Multi-Agent (Unv.) | 0.2299 | 1.0000 | 0.3713 | 0.5870 | 0.9410 | 0.0000 | 0.0000 | 1.00 / 0.00 | 641.4 |
| **Macro Avg** | **TRACE Verified (Proposed)** | **0.2299** | **1.0000** | **0.3713** | **0.5870** | **0.9410** | **0.8708** | **0.1084** | **1.00 / 1.00** | **840.3** |

- **Fig. 2:** [trace_eval_chart.png](file:///c:/Users/sraja/Downloads/repo/docs/trace_eval_chart.png) — *Macro-average comparison across 4 synthetic cases (363 events, 3 repetitions) showing recall, evidence coverage, formal verification, and explanation completeness gains.*

### B. Concrete Improvements, Contradiction Audits, and Trade-offs
1. **Recall & Coverage Over Existing Triage and RAG (+18.9% to +43.3% Recall):** Rule triage missed `18.9%` of attack events (`0.8111` recall), standalone Vector RAG missed `33.1%` (`0.6694` recall, `0.1612` coverage), and standalone Hybrid GraphRAG missed `43.2%` overall (`0.5675` macro recall; strong `0.9032` F1 on Case 1, but dropping to `0.0833` Recall@15 on Case 4 Linux logs due to sparse query-to-seed overlap, matching [1], [5]). TRACE combined semantic retrieval, timelines, and graph paths to recover **79/79 attack events (`1.0000` recall)** and **`0.9410` evidence coverage**, at the honest cost of lower raw set-level precision (`0.2299` vs `0.8731` for top-15 Vector RAG) because baseline contextual events are retained for causality.
2. **Tightened Z3 Verification (+0.8750 Micro / +0.8708 Macro Verification, +1.0000 Explanation Completeness):** Existing baselines provide `0.0000` symbolic verification or structured explanations. Adding TRACE's Z3 layer incurred only **`+198.9 ms`** mean overhead (`641.4 ms` → `840.3 ms`) and checked **40 claims** across the 4 cases (Table V): verifying **35/40 `SUPPORTED`** (`0.8750` micro rate; `0.8708` macro across cases), catching **1 `PARTIALLY_SUPPORTED`** (`CLM-7A74971979` `R-DL-STAGE-001` in Case 1 missing `has_download_indicator`), **3 `UNSUPPORTED`**, and **1 `CONTRADICTED`**.
3. **Trace-Level Explanation of Non-Supported Claims:**
   - **Case 3 (`CLM-BD719D14E1`, `R-DL-STAGE-001` → `UNSUPPORTED`, score `72`):** `ThreatAgent` emitted a dual-labeled `"Suspected External C2 / Payload Retrieval Activity"` candidate whose text contained `"payload"`; `ClaimExtractor` mapped that text to rule `R-DL-STAGE-001` ("Process downloaded or staged a payload file"). Z3 checked all four preconditions, satisfied `has_supporting_events` and `has_valid_provenance`, and failed **both** `has_download_indicator` and `has_target_file` because Case 3 telemetry only logged outbound HTTPS archive uploads (`Invoke-RestMethod -Method Put`), while the verified `R-C2-NET-001` outbound exfiltration claim itself passed `SUPPORTED`.
   - **Case 2 (`CLM-7D9E7FDA9A`, `R-CRED-001` → `CONTRADICTED`, score `35`):** Claim asserted credential dumping over cited records lacking Mimikatz/LSASS command indicators, failing `has_credential_tool_indicator`, firing an explicit contradiction, and dropping its Triage Risk Score via (6) from `87–95` down to `35`.
   - **Cases 2 & 4 (`CLM-5B19428A66` and `CLM-AFF3AD4886`, `R-AUTH-FAIL-001` → `UNSUPPORTED`):** Enforcing the tightened $\ge 5$-failure / 900 s burst precondition (`has_failed_login_burst`) rejected two under-cited candidate brute-force claims whose attached event subsets lacked 5 failures within 15 minutes, while burst-citing findings verified as `SUPPORTED`.

#### TABLE V. Per-Case TRACE Z3 Claim Breakdown & Triage Scores

| Case ID | Total Claims | Sup / Part / Unsup / Contra | Verif. Rate | Triage Scores |
|---|---:|---|---:|:---:|
| `CASE-2026-001` | 12 | 11 / 1 / 0 / 0 | 0.9167 | 84–100 |
| `CASE-2026-002` | 12 | 10 / 0 / 1 / 1 | 0.8333 | 35–95 |
| `CASE-2026-003` | 6 | 5 / 0 / 1 / 0 | 0.8333 | 72–94 |
| `CASE-2026-004` | 10 | 9 / 0 / 1 / 0 | 0.9000 | 64–100 |
| **Micro / Macro** | **40** | **35 / 1 / 3 / 1** | **0.8750 / 0.8708** | **35–100** |

### C. Research Integrity Boundaries and Limitations
TRACE does not claim that formal verification proves a real-world compromise occurred or eliminates AI hallucination. Z3 `sat` evaluates whether extracted predicates satisfy implemented security rules over trusted, SHA-256 hashed records. Current limitations include uncalibrated default retrieval/triage weights ($\alpha_s, \alpha_g, \alpha_m$), 9 fixed rule templates, single-query evaluation per synthetic case ($N_q = 1$), and offline deterministic agent execution rather than multi-gigabyte real-enterprise SIEM streams or live LLM latency trials.

---

## VI. CONCLUSION AND FUTURE WORK

This paper presented TRACE, contrasting its architecture against *Agent Audit* [2], runtime formal guardrails [3], and *chatAPT* [1], and benchmarking it across four executed baselines on 363 multi-format synthetic events over three warm repetitions. TRACE achieved `1.0000` attack recall, `0.9410` evidence coverage, `1.0000` claim provenance traceability, and `1.0000` six-part explanation completeness in `840.3 ms` mean latency (`+198.9 ms` verification overhead), formally verifying `35/40` (`0.8750` micro; `0.8708` macro) extracted claims under tightened Z3 security semantics while exposing partial, unsupported, and contradicted assertions. Future work includes real anonymized enterprise log benchmarks, multi-query ranking validation, empirical parameter calibration, and comparative commercial/local LLM evaluations.

---

## REFERENCES

[1] R. Heald, "Cyber Intelligence GraphRAGs for Behavioral Detection," SANS Institute White Paper (*chatAPT*), Jul. 9, 2026. [Online]. Available: https://www.sans.org/white-papers/cyber-intelligence-graphrags-behavioral-detection (accessed Dec. 10, 2026).  
[2] H. Zhang, Y. Nian, and Y. Zhao, "Agent Audit: A Security Analysis System for LLM Agent Applications," *arXiv preprint arXiv:2603.22853*, Mar. 2026. [Online]. Available: https://arxiv.org/abs/2603.22853 (accessed Dec. 10, 2026).  
[3] M. Balunović, L. Beurer-Kellner, M. Fischer, and M. Vechev, "AI Agents with Formal Security Guarantees," in *ICML 2024 Workshop on Next Generation of AI Safety (NextGenAISafety)*, Jul. 2024. [Online]. Available: https://mlanthology.org/icmlw/2024/balunovic2024icmlw-ai/ (accessed Dec. 10, 2026).  
[4] D. Edge et al., "From Local to Global: A GraphRAG Approach to Query-Focused Summarization," *arXiv preprint arXiv:2404.16130*, Apr. 2024. [Online]. Available: https://arxiv.org/abs/2404.16130 (accessed Dec. 10, 2026).  
[5] Z. Xiang et al., "When to Use Graphs in RAG: A Comprehensive Analysis for Graph Retrieval-Augmented Generation," in *Proc. Int. Conf. Learn. Represent. (ICLR)*, 2026 (*arXiv:2506.05690*). [Online]. Available: https://arxiv.org/abs/2506.05690 (accessed Dec. 10, 2026).  
[6] Y. Cheng, O. Bajaber, S. Tsegai, D. Song, and P. Gao, "CTINexus: Automatic Cyber Threat Intelligence Knowledge Graph Construction Using Large Language Models," in *Proc. IEEE Eur. Symp. Secur. Privacy (EuroS&P)*, 2025 (*arXiv:2410.21060*). [Online]. Available: https://arxiv.org/abs/2410.21060 (accessed Dec. 10, 2026).  
[7] N. Rastogi, S. Dutta, M. J. Zaki, A. Gittens, and C. Aggarwal, "MALOnt: An Ontology for Malware Threat Intelligence," *arXiv preprint arXiv:2006.11446*, Jun. 2020. [Online]. Available: https://arxiv.org/abs/2006.11446 (accessed Dec. 10, 2026).  
[8] R. van Os, M. Bakker, R. Bouman, M. D. van Leeuwen, M. van der Kraan, W. Mentges, and A. Piers, "TaHiTI: Targeted Hunting Integrating Threat Intelligence," Nederlandse Vereniging van Banken, Dec. 2018.  
[9] M. Bakker and R. Bouman, "DeTT&CT: Mapping Your Blue Team to MITRE ATT&CK," MB Secure, May 2019.  
[10] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection," in *Proc. 16th ACM Workshop Artif. Intell. Secur. (AISec)*, 2023, pp. 79–90, doi: 10.1145/3605764.3623985.  
[11] A. Sabelfeld and A. C. Myers, "Language-based information-flow security," *IEEE J. Sel. Areas Commun.*, vol. 21, no. 1, pp. 5–19, Jan. 2003.  
[12] S. Yao, J. Zhao, D. Yu, N. Du, I. Shafran, K. Narasimhan, and Y. Cao, "ReAct: Synergizing Reasoning and Acting in Language Models," *arXiv preprint arXiv:2210.03629*, Oct. 2022.  
[13] Q. Wu et al., "AutoGen: Enabling Next-Gen LLM Applications via Multi-Agent Conversation Framework," in *Proc. Conf. Lang. Modeling (COLM)*, 2024 (*arXiv:2308.08155*).  
[14] OWASP Foundation, "OWASP Top 10 for Agentic Applications," GenAI Security Project, Dec. 2025. [Online]. Available: https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ (accessed Dec. 10, 2026).  
[15] L. de Moura and N. Bjørner, "Z3: An Efficient SMT Solver," in *Tools and Algorithms for the Construction and Analysis of Systems (TACAS)*, LNCS 4963, Springer, 2008, pp. 337–340, doi: 10.1007/978-3-540-78800-3_24.  
[16] M. Douze et al., "The Faiss Library," *arXiv preprint arXiv:2401.08281*, Jan. 2024. [Online]. Available: https://arxiv.org/abs/2401.08281 (accessed Dec. 10, 2026).  
[17] S. Xiao, Z. Liu, P. Zhang, N. Muennighoff, D. Lian, and J.-Y. Nie, "C-Pack: Packed Resources For General Chinese Embeddings," *arXiv preprint arXiv:2309.07597*, Sep. 2023; BAAI `bge-small-en-v1.5` (384-d) model card: https://huggingface.co/BAAI/bge-small-en-v1.5 (accessed Dec. 10, 2026).  
[18] Microsoft Threat Intelligence, "Volt Typhoon Targets US Critical Infrastructure with Living-off-the-Land Techniques," May 24, 2023. [Online]. Available: https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/ (accessed Dec. 10, 2026).  
[19] MITRE Corporation, "MITRE ATT&CK Enterprise Matrix," [Online]. Available: https://attack.mitre.org/ (accessed Dec. 10, 2026).
