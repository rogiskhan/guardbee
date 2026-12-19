"""Data-only policy for one guarded tool, plus confirm_if evaluation."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

OPERATORS = frozenset({"gt", "gte", "eq", "in"})


def _ro(m):
    if not isinstance(m, Mapping):
        return m
    # "in" operands become tuples so nothing reachable from a Rule is mutable.
    return MappingProxyType({k: tuple(v) if isinstance(v, list) else v for k, v in m.items()})


@dataclass(frozen=True)
class Rule:
    name: str
    params: tuple
    bind: Mapping = field(default_factory=dict)
    step_up: bool = False
    max_auth_age: int = 300
    confirm_if: Mapping | None = None

    def __post_init__(self):
        # Freeze mappings so a validated rule cannot change; bad types are left for validate().
        object.__setattr__(self, "bind", _ro(self.bind))
        ci = self.confirm_if
        if isinstance(ci, Mapping):
            ci = MappingProxyType({k: _ro(v) for k, v in ci.items()})
        object.__setattr__(self, "confirm_if", ci)

    def validate(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("rule name must be a non-empty string")
        p = self.params
        if (not isinstance(p, tuple) or not all(isinstance(x, str) for x in p)
                or len(set(p)) != len(p)):
            raise ValueError("params must be a tuple of unique strings")
        if not isinstance(self.bind, Mapping):
            raise ValueError("bind must be a mapping")
        for k, v in self.bind.items():
            if k not in p:
                raise ValueError(f"bind key {k!r} is not a param")
            if not (v == "subject" or (isinstance(v, str) and v.startswith("resources.")
                                       and len(v) > len("resources."))):
                raise ValueError(f"bad bind target for {k!r}")
        if not isinstance(self.step_up, bool):
            raise ValueError("step_up must be a bool")
        a = self.max_auth_age
        if not isinstance(a, int) or isinstance(a, bool) or a <= 0:
            raise ValueError("max_auth_age must be a positive int")
        if self.confirm_if is None:
            return
        if not isinstance(self.confirm_if, Mapping):
            raise ValueError("confirm_if must be a mapping")
        for arg, conds in self.confirm_if.items():
            if arg not in p:
                raise ValueError(f"confirm_if arg {arg!r} is not a param")
            if not isinstance(conds, Mapping) or not conds:
                raise ValueError(f"confirm_if[{arg!r}] must be a non-empty mapping")
            for op, val in conds.items():
                if op not in OPERATORS:
                    raise ValueError(f"unknown operator {op!r}")
                if op == "in" and not isinstance(val, tuple):
                    raise ValueError("'in' needs a list")
                # operands are scalars (the allowed arg types), so nothing mutable is reachable
                if not all(x is None or isinstance(x, (str, int)) for x in (val if op == "in" else (val,))):
                    raise ValueError(f"bad operand for {op!r}")


def _num(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _holds(op, val, actual) -> bool:
    """True if the condition is met. Raises TypeError on a type mismatch."""
    if op in ("gt", "gte"):
        if not (_num(actual) and _num(val)):
            raise TypeError
        return actual > val if op == "gt" else actual >= val
    if op == "eq":
        if type(actual) is not type(val):
            raise TypeError
        return actual == val
    if not any(type(actual) is type(v) for v in val):
        raise TypeError
    return any(type(actual) is type(v) and actual == v for v in val)


def confirm_matches(rule: Rule, args: Mapping) -> bool:
    """True when confirmation is required. All conditions ANDed; any missing arg or
    type mismatch requires confirmation regardless of the other conditions (fail closed)."""
    if rule.confirm_if is None:
        return False
    met = True
    try:
        for arg, conds in rule.confirm_if.items():
            if arg not in args:
                return True
            for op, val in conds.items():
                met = _holds(op, val, args[arg]) and met
    except Exception:
        return True
    return met
