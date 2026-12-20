"""Property-based tests: decide() and parse() keep their promises on random input.

Small alphabets make rules, capabilities and arguments collide often, so the allow paths are
reached, not just the easy blocks. Hypothesis favours the smallest or first choice, so each
"usually" below makes that choice the realistic one. Set GUARDBEE_HYPOTHESIS_EXAMPLES to run more examples.
"""
import base64
import hashlib
import hmac
import json
import os
from dataclasses import replace
from types import MappingProxyType

import pytest
from hypothesis import assume, event, given, settings, strategies as st

from guardbee.decision import IDEM, Decision, decide
from guardbee.digest import action_digest, confirm_id
from guardbee.errors import InvalidToken
from guardbee.keys import Keyring
from guardbee.rules import Rule, confirm_matches
from guardbee.token import Budget, Capability, mint, parse

K = b"k" * 32
RING = Keyring({"k1": K}, "k1")
NOW = 1_000_000
OUTCOMES = {"allow", "block", "step_up", "confirm"}
SCALARS = (str, int, bool, type(None))
EXAMPLES = settings(max_examples=int(os.environ.get("GUARDBEE_HYPOTHESIS_EXAMPLES", 300)), deadline=None)

ids = st.sampled_from(["u1", "u2", "x"])
junk = st.one_of(st.none(), st.booleans(), st.integers(-3, 400), st.floats(), st.text(max_size=3),
                 st.lists(st.integers(), max_size=2), st.binary(max_size=2))
counts = st.integers(0, 6)  # tiny on purpose: amounts land exactly on limits, budgets and thresholds
ages = st.sampled_from([0, 1, 2, 3, 299, 300, 301, -1])  # seconds since login, around max_auth_age
values = st.one_of(ids, counts, ids, st.integers(-2, 300), junk)  # mostly well-typed


@st.composite
def rules(draw):
    params = tuple(draw(st.lists(st.sampled_from(["a", "b", "c"]), unique=True, max_size=3)))
    if draw(st.booleans()):
        params += (IDEM,)
    bind = {p: draw(st.sampled_from(["subject", "resources.r1", "resources.r2"]))
            for p in params if p != IDEM and draw(st.booleans())}
    free = [p for p in params if p not in bind and p != IDEM]
    confirm_if = None
    if free and draw(st.booleans()):
        op = draw(st.sampled_from(["gt", "gte", "eq", "in"]))
        val = draw(st.lists(st.one_of(counts, ids), min_size=1, max_size=2)) if op == "in" else draw(counts)
        confirm_if = {draw(st.sampled_from(free)): {op: val}}
    return Rule(name=draw(st.sampled_from(["t1", "t2"])), params=params, bind=bind,
                step_up=draw(st.booleans()), max_auth_age=draw(st.sampled_from([1, 2, 300])), confirm_if=confirm_if)


def often(draw):
    return draw(st.integers(0, 3)) != 3


@st.composite
def caps(draw, rule):
    names = [f"{rule.name}.{p}" for p in rule.params if p != IDEM and p not in rule.bind]
    return Capability(
        v=1, kid="k1", aud="svc", jti=draw(st.sampled_from(["j1", "j2"])), sub=draw(ids), sid="s1",
        tools=(rule.name, "t3") if often(draw) else tuple(draw(st.lists(st.sampled_from(["t1", "t2"]), unique=True))),
        resources=MappingProxyType({r: tuple(draw(st.lists(ids, unique=True, min_size=1, max_size=2)))
                                    for r in ("r1", "r2") if often(draw)}),
        limits=MappingProxyType({n: draw(counts) for n in names + ["t3.a"] if draw(st.booleans())}),
        budgets=MappingProxyType({n: Budget(draw(counts), "day") for n in names if draw(st.booleans())}),
        acr=draw(st.sampled_from(["basic", "strong"])), auth_time=NOW - draw(ages),
        act=draw(st.sampled_from([None, None, None, "0" * 64])), iat=NOW - 10, exp=NOW + draw(st.sampled_from([900, 300, 0, -1])))


@st.composite
def scenarios(draw):
    rule = draw(rules())
    cap = draw(caps(rule))
    keys = list(rule.params) + ["zz"]
    if often(draw):  # every unbound param, as a real call would send
        picked = [p for p in rule.params if p != IDEM and (p not in rule.bind or draw(st.booleans()))]
    else:
        picked = draw(st.lists(st.sampled_from(keys), unique=True))
    counted = {n[len(rule.name) + 1:] for n in (*cap.limits, *cap.budgets)}
    # mostly the type each param needs: a string id when bound, a count when limited
    args = {k: draw(values) if not often(draw) else draw(ids) if k in rule.bind
            else draw(counts) if k in counted else draw(values) for k in picked}
    usage = {n: draw(st.one_of(st.none(), counts, counts, junk)) for n in cap.budgets if draw(st.integers(0, 5)) != 5}
    return cap, rule, args, usage, draw(ages)


def flow(cap, rule, args, usage, age=0):
    """The honest app: the user re-authenticates (age seconds ago) for exactly the action asked about, then confirms."""
    confirmed = frozenset()
    d = decide(cap, rule, args, usage, NOW, confirmed, K)
    if d.outcome == "step_up":
        cap = replace(cap, acr="strong", act=d.action, auth_time=NOW - age)
        d = decide(cap, rule, args, usage, NOW, confirmed, K)
    if d.outcome == "confirm":
        confirmed = frozenset({d.confirm_id})
        d = decide(cap, rule, args, usage, NOW, confirmed, K)
    return cap, confirmed, d


def assert_granted(cap, rule, args, usage, confirmed, d):
    """Independent re-check of an allow, from the capability's point of view."""
    final = {k: v for k, v in d.args.items() if k != IDEM}
    assert rule.name in cap.tools and NOW < cap.exp
    assert set(final) <= set(rule.params) and all(type(v) in SCALARS for v in final.values())
    assert all(final[k] == v for k, v in args.items() if k != IDEM)  # nothing the caller sent is rewritten
    for p, target in rule.bind.items():
        owned = (cap.sub,) if target == "subject" else cap.resources[target[len("resources."):]]
        assert final[p] in owned
    for name, n in cap.limits.items():
        if name.startswith(rule.name + "."):
            v = final[name[len(rule.name) + 1:]]
            assert type(v) is int and 0 <= v <= n
    for name, b in cap.budgets.items():
        if name.startswith(rule.name + "."):
            v = final[name[len(rule.name) + 1:]]
            assert type(v) is int and (usage[name] or 0) + v <= b.max and d.charges[name] == v
    action = action_digest(K, rule.name, final)
    assert d.action == action
    if cap.act is not None or rule.step_up:
        assert cap.act == action
    if rule.step_up:
        assert cap.acr == "strong" and NOW - cap.auth_time <= rule.max_auth_age
    if confirm_matches(rule, final):
        assert confirm_id(K, cap.jti, action) in confirmed


@EXAMPLES
@given(scenarios())
def test_every_allow_is_granted_by_the_capability(s):
    cap, rule, args, usage, age = s
    first = decide(cap, rule, args, usage, NOW, frozenset(), K).outcome
    cap, confirmed, d = flow(cap, rule, args, usage, age)
    event(f"{d.outcome}: {d.reason}" + (f" (after {first})" if d.outcome == "allow" and first != "allow" else ""))
    assert d.outcome in OUTCOMES
    if d.outcome == "allow":
        assert_granted(cap, rule, args, usage, confirmed, d)


@EXAMPLES
@given(scenarios())
def test_no_capability_never_allows(s):
    _, rule, args, usage, _ = s
    assert decide(None, rule, args, usage, NOW, frozenset(), K).outcome == "block"


@EXAMPLES
@given(scenarios())
def test_decide_is_deterministic(s):
    cap, rule, args, usage, _ = s
    assert decide(cap, rule, args, usage, NOW, frozenset(), K) == decide(cap, rule, args, usage, NOW, frozenset(), K)


@EXAMPLES
@given(cap=st.one_of(junk, st.builds(object)), rule=st.one_of(rules(), junk), args=st.one_of(junk, st.dictionaries(st.text(max_size=2), values)),
       usage=junk, now=st.one_of(st.integers(), junk), confirmed=junk, key=st.one_of(st.binary(max_size=40), junk))
def test_decide_never_raises_on_junk(cap, rule, args, usage, now, confirmed, key):
    d = decide(cap, rule, args, usage, now, confirmed, key)
    assert isinstance(d, Decision) and d.outcome == "block"


claims = st.fixed_dictionaries({
    "subject": ids, "tools": st.lists(st.sampled_from(["t1", "t2"]), min_size=1, unique=True),
    "resources": st.dictionaries(st.sampled_from(["r1", "r2"]), st.lists(ids, unique=True, max_size=3)),
    "acr": st.sampled_from(["basic", "strong"]), "ttl": st.integers(1, 3600)})


def minted(c):
    limits = {f"{c['tools'][0]}.amount": 100}
    return mint(RING, audience="svc", session_id="s1", now=NOW, limits=limits, **c)


def parsed(token):
    return parse(token, RING, audience="svc", session_id="s1", now=NOW)


@EXAMPLES
@given(claims)
def test_mint_parse_round_trip(c):
    cap = parsed(minted(c))
    assert (cap.sub, cap.tools, cap.acr, cap.exp) == (c["subject"], tuple(c["tools"]), c["acr"], NOW + c["ttl"])
    assert dict(cap.resources) == {k: tuple(v) for k, v in c["resources"].items()}


@EXAMPLES
@given(claims, st.data())
def test_any_one_character_change_is_rejected(c, data):
    token = minted(c)
    i = data.draw(st.integers(0, len(token) - 1))
    ch = data.draw(st.sampled_from("AQgw_-.=+/0aZ\x00é"))
    assume(token[i] != ch)
    with pytest.raises(InvalidToken):
        parsed(token[:i] + ch + token[i + 1:])


@EXAMPLES
@given(st.text(max_size=200))
def test_random_strings_are_rejected(s):
    with pytest.raises(InvalidToken):
        parsed(s)


json_values = st.recursive(st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), st.text(max_size=4)),
                           lambda inner: st.one_of(st.lists(inner, max_size=3), st.dictionaries(st.text(max_size=4), inner, max_size=3)),
                           max_leaves=8)


@EXAMPLES
@given(claims, st.sampled_from(["v", "kid", "aud", "jti", "sub", "sid", "tools", "resources", "limits", "budgets",
                                "acr", "auth_time", "iat", "exp", "act", "extra"]), st.one_of(st.just("delete"), json_values))
def test_correctly_signed_odd_payloads_never_parse_wrongly(c, field, value):
    """Even with the key (so the signature is right), odd claims fail closed or parse to exact types."""
    body = json.loads(base64.urlsafe_b64decode(minted(c).split(".")[0] + "=="))
    if value == "delete":
        body.pop(field, None)
    else:
        body[field] = value
    raw = json.dumps(body).encode()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    try:
        cap = parsed(b64(raw) + "." + b64(hmac.new(K, raw, hashlib.sha256).digest()))
    except InvalidToken:
        return
    assert all(type(x) is str for x in (cap.kid, cap.aud, cap.jti, cap.sub, cap.sid, cap.acr))
    assert type(cap.tools) is tuple and all(type(t) is str for t in cap.tools)
    assert all(type(v) is tuple and all(type(i) is str for i in v) for v in cap.resources.values())
    assert all(type(n) is int for n in cap.limits.values()) and type(cap.auth_time) is int
    assert all(type(x) is int for x in (cap.iat, cap.exp)) and cap.act in (None, body.get("act"))
