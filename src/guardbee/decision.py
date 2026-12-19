"""decide(): the pure, deterministic gate. Any doubt is a block."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping, Optional

from .digest import action_digest, check_arg_types, confirm_id, idempotency_key
from .rules import Rule, confirm_matches
from .token import Capability

IDEM = "idempotency_key"


@dataclass(frozen=True)
class Decision:
    outcome: str  # allow | block | step_up | confirm
    reason: str
    args: Mapping
    action: Optional[str] = None
    charges: Mapping = field(default_factory=lambda: MappingProxyType({}))
    consume: tuple = ()
    confirm_id: Optional[str] = None


class _Stop(Exception):
    def __init__(self, reason, outcome="block", **kw):
        self.reason, self.outcome, self.kw = reason, outcome, kw


def _int(x) -> bool:
    return type(x) is int and x >= 0


def decide(cap, rule, args, usage, now, confirmed, key) -> Decision:
    """Pure: no clock, I/O, globals or logging. Never raises."""
    try:
        return _decide(cap, rule, args, usage, now, confirmed, key)
    except _Stop as s:
        return Decision(s.outcome, s.reason, s.kw.pop("args", MappingProxyType({})), **s.kw)
    except Exception:
        return Decision("block", "internal_error", MappingProxyType({}))


def _decide(cap, rule, args, usage, now, confirmed, key) -> Decision:
    if type(key) is not bytes or not key or type(now) is not int:
        raise TypeError("bad key or now")
    # 0. rule sanity
    if not isinstance(rule, Rule):
        raise _Stop("bad_rule")
    try:
        rule.validate()
    except ValueError:
        raise _Stop("bad_rule")
    pre = rule.name + "."
    mine = {}  # (kind, arg) -> name, for this tool only
    if cap is not None:
        if not isinstance(cap, Capability):
            raise TypeError("cap")
        # a hand-built cap with a str here would turn membership into a substring test
        if (type(cap.tools) is not tuple
                or not all(isinstance(m, Mapping) for m in (cap.resources, cap.limits, cap.budgets))
                or not all(type(ids) is tuple for ids in cap.resources.values())):
            raise _Stop("invalid_token")
        for kind, m in (("limit", cap.limits), ("budget", cap.budgets)):
            for name in m:
                if name.startswith(pre):
                    if name[len(pre):] not in rule.params:
                        raise _Stop("bad_rule")
                    mine[(kind, name)] = name[len(pre):]
    # 1-2
    if cap is None:
        raise _Stop("no_capability")
    if now >= cap.exp:
        raise _Stop("invalid_token")
    if rule.name not in cap.tools:
        raise _Stop("tool_not_allowed")
    # args shape
    if not isinstance(args, Mapping):
        raise _Stop("bad_arg_type")
    a = dict(args)
    if not set(a) <= set(rule.params):
        raise _Stop("bad_arg_type")
    for p in rule.params:
        if p not in a and p not in rule.bind and p != IDEM:
            raise _Stop("bad_arg_type")
    try:
        check_arg_types(a)
    except ValueError:
        raise _Stop("bad_arg_type")
    # 3. binding
    for p, target in rule.bind.items():
        if p in a:
            if type(a[p]) is not str:
                raise _Stop("bad_arg_type")
        if target == "subject":
            if p in a and a[p] != cap.sub:
                raise _Stop("binding_mismatch")
            a.setdefault(p, cap.sub)
        else:
            owned = cap.resources.get(target[len("resources."):])
            if owned is None:
                raise _Stop("resource_not_owned")
            if p in a:
                if a[p] not in owned:
                    raise _Stop("resource_not_owned")
            elif len(owned) == 1:
                a[p] = owned[0]
            else:
                raise _Stop("resource_ambiguous")
    a.pop(IDEM, None)
    # 4. limits (types first for limits and budgets, then limit comparison)
    for (_, name), arg in mine.items():
        if arg not in a or not _int(a[arg]):
            raise _Stop("bad_arg_type")
    for (kind, name), arg in mine.items():
        if kind == "limit" and a[arg] > cap.limits[name]:
            raise _Stop("limit_exceeded")
    # 5. budgets
    charges = {}
    for (kind, name), arg in mine.items():
        if kind != "budget":
            continue
        if name not in usage:
            raise _Stop("bad_usage")
        used = usage[name]
        if used is None:
            used = 0
        if not _int(used):
            raise _Stop("bad_usage")
        if used + a[arg] > cap.budgets[name].max:
            raise _Stop("budget_exceeded")
        charges[name] = a[arg]
    action = action_digest(key, rule.name, a)
    if cap.act is not None and cap.act != action:
        raise _Stop("act_mismatch")
    # 6. step-up
    # no lower bound: parse() already caps a future auth_time at skew, and servers' clocks differ
    if rule.step_up and not (cap.acr == "strong" and cap.act == action
                             and now - cap.auth_time <= rule.max_auth_age):
        raise _Stop("step_up_required", "step_up", args=a, action=action)
    # 7. confirmation
    consume = ("jti:" + cap.jti,) if cap.act is not None else ()
    if confirm_matches(rule, a):
        cid = confirm_id(key, cap.jti, action)
        if cid not in confirmed:
            raise _Stop("confirm_required", "confirm", args=a, action=action, confirm_id=cid)
        consume += ("confirm:" + cid,)
    # 8. allow
    if IDEM in rule.params:
        a[IDEM] = idempotency_key(key, cap.jti, action)
    return Decision("allow", "ok", a, action, MappingProxyType(charges), consume)
