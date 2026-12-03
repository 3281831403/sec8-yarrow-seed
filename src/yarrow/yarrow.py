"""Yarrow style PRNG with eight pools and fast and slow reseed thresholds.

Pools accumulate a digest and an entropy estimate.  A reseed is fast when pool
zero alone holds enough entropy; it is slow when the sum over all pools is
enough, in which case pools zero and one are consumed.  Consumed pools are
cleared, the gate counter is reset, and the generator refuses further output
after ten requests until the next reseed.
"""

from __future__ import annotations

import hashlib
import re

_POOLS = 8
_GATE = 10
_FAST_THRESHOLD = 32
_SLOW_THRESHOLD = 64
_MAX_EVENT = 32
_MAX_ESTIMATE = 256
_STATE_TEXT = re.compile(
    r"^yarrow1 K=([0-9a-f]{64}) C=([0-9a-f]{16}) G=([0-9a-f]{4}) R=([0-9a-f]{4}) "
    r"P=([0-9a-f]{512}) E=([0-9a-f]{32})\Z"
)


def _digest(data):
    return hashlib.sha256(data).digest()


def _empty_pool(index):
    return _digest(b"yarrow-empty|" + bytes([index]))


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    if not isinstance(state.get("key"), bytes) or len(state["key"]) != 32:
        raise ValueError("invalid state")
    counter = state.get("counter")
    gate = state.get("gate")
    reseeds = state.get("reseed")
    pools = state.get("pools")
    if type(counter) is not int or not (0 <= counter < 2 ** 64):
        raise ValueError("invalid state")
    if type(gate) is not int or not (0 <= gate <= _GATE):
        raise ValueError("invalid state")
    if type(reseeds) is not int or not (0 <= reseeds < 2 ** 16):
        raise ValueError("invalid state")
    if not isinstance(pools, list) or len(pools) != _POOLS:
        raise ValueError("invalid state")
    for pool in pools:
        if not isinstance(pool, dict):
            raise ValueError("invalid state")
        if not isinstance(pool.get("digest"), bytes) or len(pool["digest"]) != 32:
            raise ValueError("invalid state")
        if type(pool.get("estimate")) is not int or not (0 <= pool["estimate"] <= _MAX_ESTIMATE):
            raise ValueError("invalid state")
    return state


def initialize(seed):
    """Create a state whose key is derived from the seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    seed = bytes(seed)
    return {
        "key": _digest(b"yarrow-key|" + seed),
        "counter": 0,
        "gate": 0,
        "reseed": 0,
        "pools": [{"digest": _empty_pool(index), "estimate": 0} for index in range(_POOLS)],
    }


def add_entropy(state, source, pool, data):
    """Mix an entropy event into one pool and raise its estimate."""
    _check_state(state)
    if type(source) is not int or not (0 <= source <= 255):
        raise ValueError("invalid source")
    if type(pool) is not int or not (0 <= pool < _POOLS):
        raise ValueError("invalid pool")
    if not isinstance(data, (bytes, bytearray)) or not (1 <= len(data) <= _MAX_EVENT):
        raise ValueError("invalid event")
    data = bytes(data)
    pools = [dict(item) for item in state["pools"]]
    pools[pool]["digest"] = _digest(pools[pool]["digest"] + bytes([source, len(data)]) + data)
    pools[pool]["estimate"] = min(_MAX_ESTIMATE, pools[pool]["estimate"] + len(data))
    mixed = dict(state)
    mixed["pools"] = pools
    return mixed


def _reseed_material(state):
    if state["pools"][0]["estimate"] >= _FAST_THRESHOLD:
        return [0]
    total = sum(pool["estimate"] for pool in state["pools"])
    if total >= _SLOW_THRESHOLD:
        return [0, 1]
    raise ValueError("insufficient entropy")


def reseed(state):
    """Consume the scheduled pools and reset the gate."""
    _check_state(state)
    used = _reseed_material(state)
    material = b"yarrow-reseed|" + bytes([state["reseed"] & 0xFF])
    for index in used:
        material += state["pools"][index]["digest"]
    key = _digest(material)
    pools = [dict(item) for item in state["pools"]]
    for index in used:
        pools[index]["digest"] = _empty_pool(index)
        pools[index]["estimate"] = 0
    reseeded = dict(state)
    reseeded["key"] = key
    reseeded["counter"] = 0
    reseeded["gate"] = 0
    reseeded["reseed"] = state["reseed"] + 1
    reseeded["pools"] = pools
    return reseeded


def generate(state, length):
    """Produce output bytes while the gate allows it."""
    _check_state(state)
    if type(length) is not int or not (1 <= length <= 65536):
        raise ValueError("invalid length")
    if state["gate"] >= _GATE:
        raise ValueError("reseed required")
    key = state["key"]
    counter = state["counter"]
    output = bytearray()
    blocks = 0
    while len(output) < length:
        output.extend(
            _digest(
                key
                + b"yarrow-block|"
                + counter.to_bytes(8, "big")
                + blocks.to_bytes(8, "big")
            )
        )
        blocks += 1
    advanced = dict(state)
    advanced["counter"] = counter + blocks
    advanced["gate"] = state["gate"] + 1
    return advanced, bytes(output[:length])


def encode_state(state):
    """Render the generator state as canonical text."""
    _check_state(state)
    pool_text = b"".join(pool["digest"] for pool in state["pools"]).hex()
    estimate_text = "".join("%04x" % pool["estimate"] for pool in state["pools"])
    return "yarrow1 K=%s C=%016x G=%04x R=%04x P=%s E=%s" % (
        state["key"].hex(),
        state["counter"],
        state["gate"],
        state["reseed"],
        pool_text,
        estimate_text,
    )


def decode_state(text):
    """Parse canonical state text and reject non-canonical encodings."""
    if not isinstance(text, str):
        raise ValueError("invalid state")
    match = _STATE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid state")
    pool_text = match.group(5)
    estimate_text = match.group(6)
    pools = []
    for index in range(_POOLS):
        digest = bytes.fromhex(pool_text[index * 64:(index + 1) * 64])
        estimate = int(estimate_text[index * 4:(index + 1) * 4], 16)
        pools.append({"digest": digest, "estimate": estimate})
    state = {
        "key": bytes.fromhex(match.group(1)),
        "counter": int(match.group(2), 16),
        "gate": int(match.group(3), 16),
        "reseed": int(match.group(4), 16),
        "pools": pools,
    }
    _check_state(state)
    return state