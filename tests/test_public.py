"""Public contract tests for the Yarrow style pool generator."""

from __future__ import annotations

import pytest

from yarrow import (
    add_entropy,
    decode_state,
    encode_state,
    generate,
    initialize,
    reseed,
)

SEED = bytes(range(32))
KEY0 = "7f2971211f938837cc5807ce6c9212562080c5876df0aa67ad8e0f6a824cab48"
KEY_FAST = "2d3d1c230444e4debe99ddf5e226c2ebb315c62ee4e921852a163733c481a787"
KEY_SLOW = "5924ebef75bf76626050377e8cc6dc13f32406b88043f3bf6388fdb0ca9b2798"
OUT1 = bytes.fromhex("bb5fcad1f51dbf46f4cee3cc1646b3a1e461d3f8b7eebcd2f014e45f13369984")


def _fast():
    state = initialize(SEED)
    state = add_entropy(state, 1, 0, b"a" * 32)
    return reseed(state)


def _slow():
    state = initialize(SEED)
    state = add_entropy(state, 2, 1, b"b" * 32)
    state = add_entropy(state, 3, 2, b"c" * 32)
    return reseed(state)


def test_public_initialization_and_text() -> None:
    state = initialize(SEED)
    assert state["key"].hex() == KEY0
    assert state["counter"] == 0
    assert state["gate"] == 0
    assert state["reseed"] == 0
    assert len(state["pools"]) == 8
    assert all(pool["estimate"] == 0 for pool in state["pools"])
    assert decode_state(encode_state(state)) == state
    with pytest.raises(ValueError):
        initialize(b"short")


def test_public_fast_reseed() -> None:
    raw = add_entropy(initialize(SEED), 1, 0, b"a" * 32)
    state = reseed(raw)
    assert state["key"].hex() == KEY_FAST
    assert state["reseed"] == 1
    assert state["gate"] == 0
    assert all(pool["estimate"] == 0 for pool in state["pools"])
    assert state["pools"][0]["digest"] != raw["pools"][0]["digest"]
    assert state["pools"][0]["digest"] == initialize(SEED)["pools"][0]["digest"]


def test_public_generate_output() -> None:
    state = _fast()
    advanced, data = generate(state, 32)
    assert data == OUT1
    assert advanced["counter"] == 1
    assert advanced["gate"] == 1
    assert advanced["key"] == state["key"]


def test_public_slow_reseed() -> None:
    state = _slow()
    assert state["key"].hex() == KEY_SLOW
    assert state["pools"][1] == {"digest": state["pools"][1]["digest"], "estimate": 0}
    assert state["pools"][2]["estimate"] == 32
    with pytest.raises(ValueError):
        reseed(add_entropy(initialize(SEED), 1, 0, b"tiny"))


def test_public_gate_is_enforced() -> None:
    state = _fast()
    for _ in range(10):
        state, _ = generate(state, 1)
    assert state["gate"] == 10
    with pytest.raises(ValueError):
        generate(state, 1)
    revived = reseed(add_entropy(state, 5, 0, b"e" * 32))
    assert revived["gate"] == 0
    generate(revived, 1)
    with pytest.raises(ValueError):
        add_entropy(state, 0, 8, b"x")
    with pytest.raises(ValueError):
        add_entropy(state, 0, 0, b"x" * 33)