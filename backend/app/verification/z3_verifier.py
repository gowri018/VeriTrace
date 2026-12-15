"""
Module 3 & Module 4: Z3 Symbolic Verification Engine (Phase 4).

Uses `z3.Solver()` to symbolically check whether a structured Claim and its
observed evidence/relationship conditions satisfy the formal cybersecurity rule
without contradictions.

Important research integrity note:
  Formal verification checks whether a structured claim satisfies the implemented
  evidence and logical rules — it does NOT prove that an entire cyberattack occurred.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import z3

from app.verification.evidence_checker import EvidenceCheckResult


@dataclass(frozen=True)
class Z3VerificationOutput:
    status: str  # SUPPORTED | PARTIALLY_SUPPORTED | UNSUPPORTED | CONTRADICTED | INSUFFICIENT_EVIDENCE
    ui_badge: str  # VERIFIED | WARNING | UNVERIFIED | CONTRADICTED
    rule_id: str
    rule_satisfied: bool
    has_contradiction: bool
    satisfied_conditions: list[str] = field(default_factory=list)
    missing_conditions: list[str] = field(default_factory=list)
    solver_status: str = "sat"
    formula: str = ""
    model_assignments: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "ui_badge": self.ui_badge,
            "rule_id": self.rule_id,
            "rule_satisfied": self.rule_satisfied,
            "has_contradiction": self.has_contradiction,
            "satisfied_conditions": list(self.satisfied_conditions),
            "missing_conditions": list(self.missing_conditions),
            "solver_status": self.solver_status,
            "formula": self.formula,
            "model_assignments": dict(self.model_assignments),
        }


class Z3SymbolicVerifier:
    """Symbolic verifier backed by Z3 SMT solver."""

    def verify(self, check: EvidenceCheckResult) -> Z3VerificationOutput:
        rule = check.rule
        conds = check.conditions
        has_contradiction_obs = len(check.contradictions) > 0

        solver = z3.Solver()

        cond_vars: dict[str, z3.BoolRef] = {name: z3.Bool(name) for name in rule.required_conditions}
        contradiction_var = z3.Bool("has_contradiction")
        rule_satisfied_var = z3.Bool("rule_satisfied")

        # Formal rule definition:
        #   rule_satisfied <==> (AND(required_conditions) AND NOT(has_contradiction))
        required_conj = z3.And(*cond_vars.values()) if cond_vars else z3.BoolVal(True)
        solver.add(rule_satisfied_var == z3.And(required_conj, z3.Not(contradiction_var)))

        # Assert observed facts from EvidenceChecker
        for name, val in conds.items():
            solver.add(cond_vars[name] == z3.BoolVal(bool(val)))
        solver.add(contradiction_var == z3.BoolVal(has_contradiction_obs))

        sat = solver.check()
        solver_status = str(sat)
        model_assignments: dict[str, bool] = {}
        rule_satisfied = False
        if sat == z3.sat:
            model = solver.model()
            rule_satisfied = z3.is_true(model.eval(rule_satisfied_var, model_completion=True))
            for name, var in cond_vars.items():
                model_assignments[name] = z3.is_true(model.eval(var, model_completion=True))
            model_assignments["has_contradiction"] = z3.is_true(model.eval(contradiction_var, model_completion=True))
            model_assignments["rule_satisfied"] = rule_satisfied

        satisfied = [k for k, v in conds.items() if v]
        missing = [k for k, v in conds.items() if not v]

        # Determine exact Module 4 Verification State
        if has_contradiction_obs:
            status = "CONTRADICTED"
            ui_badge = "CONTRADICTED"
        elif not check.claim.evidence_ids:
            status = "INSUFFICIENT_EVIDENCE"
            ui_badge = "UNVERIFIED"
        elif not check.events:
            status = "UNSUPPORTED"
            ui_badge = "UNVERIFIED"
        elif rule_satisfied:
            status = "SUPPORTED"
            ui_badge = "VERIFIED"
        elif len(satisfied) > 0:
            # Distinguish domain-specific evidence present vs purely missing supporting predicates
            domain_conds = [c for c in satisfied if c not in ("has_supporting_events", "has_valid_provenance")]
            if domain_conds or len(rule.required_conditions) <= 2:
                status = "PARTIALLY_SUPPORTED"
                ui_badge = "WARNING"
            else:
                status = "UNSUPPORTED"
                ui_badge = "UNVERIFIED"
        else:
            status = "UNSUPPORTED"
            ui_badge = "UNVERIFIED"

        formula = f"rule_satisfied := ({' AND '.join(rule.required_conditions)}) AND NOT(has_contradiction)"
        return Z3VerificationOutput(
            status=status,
            ui_badge=ui_badge,
            rule_id=rule.rule_id,
            rule_satisfied=rule_satisfied,
            has_contradiction=has_contradiction_obs,
            satisfied_conditions=satisfied,
            missing_conditions=missing,
            solver_status=solver_status,
            formula=formula,
            model_assignments=model_assignments,
        )
