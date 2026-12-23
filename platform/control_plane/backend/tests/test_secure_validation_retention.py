"""Secure T09: every durable thing has an end, and nothing is left without an owner.

Rows expire by the table's `ttl` attribute (jobs 90 days, datasets 180 days); dataset objects expire by the bucket lifecycle
(181 days, see test_secure_validation_iac.py); gateway key references are deleted by the maintenance sweep. These tests pin the
application side: which rows carry which ttl, and that a failed write leaves no unreferenced object behind.
"""

from __future__ import annotations

import json
import threading
from datetime import timedelta

import pytest
from botocore.exceptions import ClientError

from secure_jobs_world import ALICE, ALICE_AUTH, world  # noqa: F401 - `world` is the fixture

from secure import gateway_keys as gk, jobs


def days_from_now(world, ttl):
    return round((ttl - world.clock.now.timestamp()) / 86400)


def test_every_row_the_feature_writes_has_an_expiry_and_datasets_outlive_runs(world):
    world.issue_key()
    job = world.submit_gateway()
    world.run(job.id)
    jobs.sweep_key_references()
    rows = world.all_rows()
    assert rows and all("ttl" in r for r in rows), [(r["pk"], r["sk"]) for r in rows if "ttl" not in r]  # nothing lives forever
    by_kind = {}
    for r in rows:
        by_kind.setdefault(r["pk"].split("#")[0], set()).add(days_from_now(world, int(r["ttl"])))
    assert by_kind["DATASET"] == {180} and by_kind["JOB"] == {90} and by_kind["BUDGET"] == {90} and by_kind["KEYREF"] == {90}
    assert by_kind["ACTOR"] <= {90, 180}  # job listings 90 days, dataset listings 180
    assert max(by_kind["JOB"]) < min(by_kind["DATASET"])  # a dataset reference never expires before the runs that cite it


def test_a_failed_row_write_deletes_the_object_it_would_have_owned(world):
    class Broken:
        def put_item(self, **kw):
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "PutItem")

        def query(self, **kw):
            return {"Items": []}

    world.deps.store._t = Broken()
    with pytest.raises(jobs.JobError) as e:
        world.dataset()
    assert e.value.status == 503
    assert world.s3.list_objects_v2(Bucket="artifacts").get("KeyCount") == 0  # no unreferenced object


def test_an_ambiguous_row_write_keeps_the_object_because_the_row_may_exist(world):
    class Slow:
        def put_item(self, **kw):
            raise ClientError({"Error": {"Code": "InternalServerError", "Message": "x"}}, "PutItem")

        def query(self, **kw):
            return {"Items": []}

    world.deps.store._t = Slow()
    with pytest.raises(jobs.JobError):
        world.dataset()
    assert world.s3.list_objects_v2(Bucket="artifacts")["KeyCount"] == 1


def test_a_concurrent_identical_creation_never_deletes_the_winners_object(world):
    out = []

    def go():
        out.append(world.dataset())

    threads = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len({o["dataset_id"] for o in out}) == 1 and len({o["digest"] for o in out}) == 1
    keys = [o["Key"] for o in world.s3.list_objects_v2(Bucket="artifacts")["Contents"]]
    assert len(keys) == 1
    ds = out[0]
    assert world.deps.payloads.get(keys[0], ds["digest"], 100_000)  # the object the row names is still there and intact


def test_a_finished_run_leaves_no_active_row_no_staged_key_and_nothing_to_sweep(world):
    world.issue_key()
    job = world.submit_gateway()
    world.run(job.id)
    assert world.deps.store.query("ACTIVE", "") == []
    assert jobs.sweep_key_references()["deleted"] == 1
    assert jobs.sweep() == {"examined": 0, "enqueued": 0, "settled": 0, "cleared": 0, "failed": 0}
    assert [r["state"] for r in world.deps.store.query(gk.KEYREF_PK, "REF#")] == ["deleted"] or world.deps.store.query(gk.KEYREF_PK, "REF#") == []
