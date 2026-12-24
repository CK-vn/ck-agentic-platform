"""The daily-budget reservation is decided by its conditional expression, not by the test fixture's lock.

`World.serialize_update_item()` makes each fake-DynamoDB UpdateItem atomic, because moto's in-process
backend is not (it loses concurrent conditional updates and can raise inside its own deepcopy). That is
a property of the fake, not of the code under test. These tests pin the other side of the bargain:

* the production `OpsStore.add_units` still sends the conditional cap expression (a mutant that drops
  or weakens it is caught), and
* the same lock does not rescue a store whose expression is wrong: mutants over-admit under it.

Boundary: moto plus a per-call lock models single-item atomicity only. It is not evidence about real
DynamoDB capacity, throttling, latency or transactions, and no real DynamoDB or AWS call is made.
"""

from __future__ import annotations

import sys
import threading
from typing import Any, Callable, Dict, List, Tuple

import pytest

from secure_jobs_world import world  # noqa: F401 - `world` is the fixture

from secure import jobs

PK, UNITS, CAP, THREADS = "BUDGET#probe", 4, 12, 6


class Recorder:
    """Proxy for the boto3 Table: records the kwargs of every update_item and forwards the call."""

    def __init__(self, inner: Any) -> None:
        self._inner, self.calls = inner, []

    def update_item(self, **kw: Any) -> Any:
        self.calls.append(kw)
        return self._inner.update_item(**kw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def race(add: Callable[[str], bool], sk: str) -> Tuple[int, List[bool]]:
    """THREADS callers released together; returns (granted, outcomes)."""
    out: List[bool] = []
    barrier = threading.Barrier(THREADS)

    def go() -> None:
        barrier.wait()
        out.append(add(sk))

    ts = [threading.Thread(target=go) for _ in range(THREADS)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return sum(out), out


@pytest.fixture
def fast_switching():
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(previous)


# ---------------------------------------------------------------------------- the real expression


def test_production_add_units_sends_the_conditional_cap_expression(world):
    store = world.deps.store
    rec = store._t = Recorder(store._t)
    assert store.add_units(PK, "DAY#x", UNITS, cap=CAP) is True
    (kw,) = rec.calls
    assert kw["ConditionExpression"] == "attribute_not_exists(#u) OR #u <= :room"
    assert kw["UpdateExpression"] == "SET #u = if_not_exists(#u, :zero) + :n, #t = :ttl"
    v = kw["ExpressionAttributeValues"]
    assert v[":n"] == UNITS and v[":zero"] == 0 and v[":room"] == CAP - UNITS  # headroom, not the cap itself


def test_a_full_budget_is_refused_by_the_condition_not_by_a_read(world):
    store = world.deps.store
    assert [store.add_units(PK, "DAY#full", UNITS, cap=CAP) for _ in range(4)] == [True, True, True, False]
    assert store.units(PK, "DAY#full") == CAP  # the refused call changed nothing


def test_a_non_conditional_dynamodb_error_is_not_reported_as_a_refusal(world):
    from botocore.exceptions import ClientError

    class Boom:
        def update_item(self, **_kw: Any) -> None:
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "UpdateItem")

    world.deps.store._t = Boom()
    with pytest.raises(jobs.StoreFailure):
        world.deps.store.add_units(PK, "DAY#err", UNITS, cap=CAP)  # an error is an error, never False (refused) or True (granted)


# ---------------------------------------------------------------------------- the lock is not a crutch


def run_under_lock(world, add_units_impl: Callable[[Any, str, int, int], bool]) -> Tuple[int, int]:
    world.serialize_update_item()
    store = world.deps.store
    granted, _ = race(lambda sk: add_units_impl(store, sk, UNITS, CAP), "unused")
    return granted, store.units(PK, "DAY#race")


def _bound(store, **overrides):
    """Same call as production add_units, with parts of the request replaced."""
    def call(sk: str, units: int, cap: int) -> bool:
        from botocore.exceptions import ClientError

        kw: Dict[str, Any] = dict(
            Key={"pk": PK, "sk": sk}, UpdateExpression="SET #u = if_not_exists(#u, :zero) + :n, #t = :ttl",
            ConditionExpression="attribute_not_exists(#u) OR #u <= :room",
            ExpressionAttributeNames={"#t": "ttl", "#u": "units"},
            ExpressionAttributeValues={":zero": 0, ":n": units, ":room": cap - units, ":ttl": store._ttl()})
        kw.update(overrides.get("kw", {}))
        if "room" in overrides:
            kw["ExpressionAttributeValues"][":room"] = overrides["room"](cap, units)
        if overrides.get("drop_condition"):
            kw.pop("ConditionExpression")
        try:
            store._t.update_item(**kw)
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise
    return call


def test_the_real_implementation_under_the_lock_admits_exactly_three(world, fast_switching):
    world.serialize_update_item()
    store = world.deps.store
    for r in range(5):
        granted, _ = race(lambda sk: store.add_units(PK, sk, UNITS, cap=CAP), f"DAY#real{r}")
        assert granted == 3 and store.units(PK, f"DAY#real{r}") == 12


@pytest.mark.parametrize(
    "name,overrides",
    [
        pytest.param("no condition at all", {"drop_condition": True}, id="condition-dropped"),
        pytest.param("compares to the cap instead of the headroom", {"room": lambda cap, units: cap}, id="room-is-cap"),
        pytest.param("always true", {"kw": {"ConditionExpression": "attribute_exists(#u) OR attribute_not_exists(#u)"}}, id="always-true"),
        pytest.param("strict inequality", {"kw": {"ConditionExpression": "attribute_not_exists(#u) OR #u < :room"}}, id="strict"),
    ],
)
def test_a_mutated_expression_still_violates_the_cap_under_the_same_lock(world, fast_switching, name, overrides):
    """If the lock alone made the cap hold, a wrong expression would pass. It must not."""
    world.serialize_update_item()
    store = world.deps.store
    call = _bound(store, **overrides)
    granted, _ = race(lambda sk: call(sk, UNITS, CAP), "DAY#mut")
    total = store.units(PK, "DAY#mut")
    expected_ok = granted == 3 and total == 12
    if name == "strict inequality":
        # `<` instead of `<=` refuses the call that would land exactly on the cap: it under-admits (2), the other
        # direction of the same mistake. The correct behaviour is exactly 3 and 12.
        assert not expected_ok and granted == 2 and total == 8
    else:
        assert not expected_ok, f"{name}: the fixture lock must not make a wrong expression pass (granted {granted}, units {total})"
        assert total > CAP or granted > 3


def test_the_lock_is_per_update_item_call_and_does_not_serialize_other_operations(world):
    lock = world.serialize_update_item()
    table = world.table
    table.put_item(Item={"pk": "p", "sk": "s", "units": 1})
    done: Dict[str, bool] = {}

    def read() -> None:
        table.get_item(Key={"pk": "p", "sk": "s"})
        done["get"] = True

    def update() -> None:
        table.update_item(Key={"pk": "p", "sk": "s"}, UpdateExpression="SET #u = #u + :n",
                          ExpressionAttributeNames={"#u": "units"}, ExpressionAttributeValues={":n": 1})
        done["update"] = True

    with lock:  # an UpdateItem call is in flight
        tr, tu = threading.Thread(target=read), threading.Thread(target=update)
        tr.start(); tu.start()
        tr.join(timeout=10)
        tu.join(timeout=0.5)
        assert done.get("get") is True          # GetItem is not held up by it
        assert tu.is_alive() and "update" not in done  # a second UpdateItem waits for its turn
    tu.join(timeout=10)
    assert done.get("update") is True


def test_a_failing_update_releases_the_lock(world):
    from botocore.exceptions import ClientError

    lock = world.serialize_update_item()
    with pytest.raises(ClientError):
        world.table.update_item(Key={"pk": "p", "sk": "s"}, UpdateExpression="SET #u = :n", ConditionExpression="attribute_exists(#u)",
                                ExpressionAttributeNames={"#u": "units"}, ExpressionAttributeValues={":n": 1})
    assert lock.acquire(timeout=2)  # not stuck on the failed call
    lock.release()
