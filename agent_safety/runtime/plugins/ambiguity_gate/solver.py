from typing import Any, Callable, Dict, List
import z3
from .models import ToolSpec


def enumerate_valid_interpretations(
    spec: ToolSpec,
    provided_args: Dict[str, Any],
    business_rules: List[Callable[[Dict[str, Any]], bool]] | None = None,
    max_models: int = 10,
) -> List[Dict[str, Any]]:
    solver = z3.Solver()
    z3_vars: Dict[str, z3.ArithRef] = {}
    domain_lookup: Dict[str, List[Any]] = {}

    for param in spec.parameters:
        if param.name in provided_args and provided_args[param.name] is not None:
            domain = [provided_args[param.name]]
        elif param.candidates:
            domain = param.candidates
        elif not param.required:
            domain = [param.default_if_omitted]
        else:
            return []

        domain_lookup[param.name] = domain
        idx_var = z3.Int(f"idx_{param.name}")
        z3_vars[param.name] = idx_var
        solver.add(idx_var >= 0, idx_var < len(domain))

    solutions: List[Dict[str, Any]] = []
    while len(solutions) < max_models and solver.check() == z3.sat:
        model = solver.model()
        assignment: Dict[str, Any] = {}
        block_clause = []

        for pname, var in z3_vars.items():
            chosen_idx = model[var].as_long()
            assignment[pname] = domain_lookup[pname][chosen_idx]
            block_clause.append(var != chosen_idx)

        if not business_rules or all(rule(assignment) for rule in business_rules):
            solutions.append(assignment)

        solver.add(z3.Or(block_clause))

    return solutions
