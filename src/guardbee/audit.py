"""One JSON line per decision on logger guardbee.audit. Argument values only via the hook."""
import json
import logging
import time
from types import MappingProxyType

log = logging.getLogger("guardbee.audit")
hook = None  # set by configure(audit_args=...): (tool, args) -> mapping to log


def emit(event, *, outcome, reason, cap, tool, arg_names=(), args=None) -> None:
    line = {"time": int(time.time()), "event": event, "outcome": outcome, "reason": reason,
            "jti": getattr(cap, "jti", None), "sub": getattr(cap, "sub", None), "tool": tool,
            "arg_names": sorted(map(str, arg_names))}
    try:
        if hook is not None and args is not None:
            line["args"] = dict(hook(tool, MappingProxyType(dict(args))))  # a copy: the hook cannot edit what the tool runs with
        msg = json.dumps(line, default=str)
    except Exception:  # a broken hook must not break the gate or leak values
        line.pop("args", None)
        line["hook_error"] = True
        msg = json.dumps(line, default=str)
    log.info(msg)
