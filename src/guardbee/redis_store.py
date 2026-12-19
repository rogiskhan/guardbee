"""Redis-backed Store (optional extra: pip install guardbee[redis]). Fails closed."""
import logging
import re
from collections.abc import Sequence

from .errors import StoreError
from .store import MAX_AMOUNT, _int

_NUM = re.compile(r"(0|[1-9][0-9]*)")

# KEYS[i] pairs with ARGV[3i-2..3i] = amount, max, ttl. Duplicate keys accumulate,
# checked in order exactly like MemoryStore. Every read/validate happens before any
# write, so an error reply can never leave a half-applied charge.
_LUA = """
local cur, add, ttl, order = {}, {}, {}, {}
for i, k in ipairs(KEYS) do
  local amount = tonumber(ARGV[3*i-2])
  local max = tonumber(ARGV[3*i-1])
  if amount == nil or max == nil or tonumber(ARGV[3*i]) == nil then
    return redis.error_reply('guardbee: bad argument')
  end
  if cur[k] == nil then
    local v = redis.call('GET', k)
    if v == false then
      v = 0
    elseif v == '0' or string.match(v, '^[1-9][0-9]*$') then
      v = tonumber(v)
      if v > %d then return redis.error_reply('guardbee: corrupt value') end
    else
      return redis.error_reply('guardbee: corrupt value')
    end
    cur[k] = v
    add[k] = 0
    order[#order + 1] = k
  end
  local total = cur[k] + amount
  if total > max then return 0 end
  cur[k] = total
  add[k] = add[k] + amount
  ttl[k] = ARGV[3*i]
end
for _, k in ipairs(order) do
  redis.call('INCRBY', k, string.format('%%.0f', add[k]))
  redis.call('EXPIRE', k, ttl[k])
end
return 1
""" % MAX_AMOUNT


class RedisStore:
    def __init__(self, client, *, check_eviction: bool = True) -> None:
        import redis  # lazy: core never needs it
        self._errs = (redis.RedisError, OSError)
        self._c = client
        self._script = client.register_script(_LUA)
        if check_eviction:
            log = logging.getLogger("guardbee")
            try:
                pol = client.config_get("maxmemory-policy").get("maxmemory-policy")
                if isinstance(pol, bytes):
                    pol = pol.decode()
                if pol != "noeviction":
                    log.warning("guardbee RedisStore: maxmemory-policy is %r, not 'noeviction'; "
                                "Redis may evict budget counters and one-time ids", pol)
            except self._errs:
                log.warning("guardbee RedisStore: could not check maxmemory-policy; make sure "
                            "it is 'noeviction' or counters may be evicted")

    def get(self, key: str) -> int | None:
        try:
            v = self._c.get(key)
        except self._errs:
            raise StoreError("redis error") from None
        if v is None:
            return None
        if isinstance(v, bytes):
            v = v.decode("ascii", "replace")
        if type(v) is not str or not _NUM.fullmatch(v) or int(v) > MAX_AMOUNT:
            raise StoreError("invalid stored value")
        return int(v)

    def check_and_add(self, items: Sequence[tuple[str, int, int, int]]) -> bool:
        keys, argv = [], []
        for key, amount, mx, ttl in items:
            _int(amount, 0, "amount"), _int(mx, 0, "max"), _int(ttl, 1, "ttl")
            keys.append(key)
            argv += [amount, mx, ttl]
        if not keys:
            return True
        try:
            return self._script(keys=keys, args=argv) == 1
        except self._errs:
            raise StoreError("redis error") from None

    def consume_once(self, id: str, ttl: int) -> bool:
        _int(ttl, 1, "ttl")
        try:
            return bool(self._c.set(id, 1, nx=True, ex=ttl))
        except self._errs:
            raise StoreError("redis error") from None
