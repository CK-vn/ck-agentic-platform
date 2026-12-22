"""Secure T04: approval state machine — quorum, distinct voters, races, single execution.

Exercises `secure.commands` directly with plain verified actor values. `CasTable` applies
conditions atomically under a lock, so the threaded tests below are real races against
compare-and-swap semantics; one test also checks the same conditions against moto's
DynamoDB so the fake is not the only witness.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

import pytest

from secure_gate_fakes import CasTable, install_gate, policy

from core.rbac import Role
from secure import commands
from secure.commands import Actor

REQ = Actor("alice@example.com", Role.OPERATOR)
A1 = Actor("bob@example.com", Role.ADMIN)
A2 = Actor("carol@example.com", Role.ADMIN)
A3 = Actor("dave@example.com", Role.ADMIN)
OP = Actor("erin@example.com", Role.OPERATOR)


@pytest.fixture
def gate(monkeypatch):
    return install_gate(monkeypatch, [policy(quorum=2)])


def _prepare(key="idem-race-0001", revision="rev-1", **kw):
    return commands.prepare_command(REQ, "application:deploy", "agent-x", revision, key, **kw)


def test_quorum_two_requires_two_distinct_non_requester_admins(gate):
    intent = _prepare()
    assert intent.status == "pending" and intent.quorum == 2

    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(REQ, intent.intent_id, "approve")
    with pytest.raises(commands.SelfApproval):  # the requester's dev-auth spelling is the same person
        commands.cast_vote(Actor("Alice@example.com (dev-auth, unverified)", Role.ADMIN), intent.intent_id, "approve")
    with pytest.raises(commands.InsufficientRole):
        commands.cast_vote(OP, intent.intent_id, "approve")

    s1 = commands.cast_vote(A1, intent.intent_id, "approve")
    assert (s1.status, s1.approvals, s1.transitioned) == ("pending", ("bob@example.com",), False)
    with pytest.raises(commands.DuplicateVote):
        commands.cast_vote(Actor("BOB@example.com", Role.ADMIN), intent.intent_id, "approve")
    assert commands.get_intent(intent.intent_id).row["approvals_count"] == 1

    s2 = commands.cast_vote(A2, intent.intent_id, "approve")
    assert (s2.status, s2.transitioned, len(s2.approvals)) == ("approved", True, 2)


def test_unverified_actor_is_refused(gate):
    with pytest.raises(commands.Unauthenticated):
        commands.prepare_command(Actor("", Role.ADMIN), "application:deploy", "agent-x", "r", "idem-race-0002")
    intent = _prepare()
    with pytest.raises(commands.Unauthenticated):
        commands.cast_vote(Actor("dev-auth (unverified)", Role.ADMIN), intent.intent_id, "approve")


def test_claim_before_quorum_is_refused(gate):
    intent = _prepare()
    commands.cast_vote(A1, intent.intent_id, "approve")
    with pytest.raises(commands.ApprovalPending):
        commands.claim_execution(intent.intent_id, "rev-1")


def test_expiry_blocks_vote_and_claim(gate):
    intent = _prepare()
    later = datetime.now(timezone.utc) + timedelta(hours=5)  # sla_hours=4
    with pytest.raises(commands.Expired):
        commands.cast_vote(A1, intent.intent_id, "approve", now=later)
    assert commands.get_intent(intent.intent_id).status == "expired"
    with pytest.raises(commands.NotPending):
        commands.claim_execution(intent.intent_id, "rev-1")


def test_approved_but_stale_approval_cannot_execute(gate):
    gate.policies.policies = [policy(quorum=1)]
    intent = _prepare()
    commands.cast_vote(A1, intent.intent_id, "approve")
    with pytest.raises(commands.Expired):
        commands.claim_execution(intent.intent_id, "rev-1", now=datetime.now(timezone.utc) + timedelta(hours=5))


def test_revision_mismatch_requires_new_approval(gate):
    gate.policies.policies = [policy(quorum=1)]
    intent = _prepare()
    commands.cast_vote(A1, intent.intent_id, "approve")
    with pytest.raises(commands.RevisionMismatch):
        commands.claim_execution(intent.intent_id, "rev-2")
    assert commands.get_intent(intent.intent_id).execution_state == "none"


def test_policy_edit_after_approval_invalidates_it(gate):
    gate.policies.policies = [policy(quorum=1)]
    intent = _prepare()
    commands.cast_vote(A1, intent.intent_id, "approve")
    gate.policies.policies = [policy(quorum=1, updated_at="2026-12-02T00:00:00+00:00")]
    with pytest.raises(commands.PolicyChanged):
        commands.claim_execution(intent.intent_id, "rev-1")
    gate.policies.policies = [policy(mode="deny")]
    with pytest.raises(commands.PolicyDenied):
        commands.claim_execution(intent.intent_id, "rev-1")
    gate.policies.read_ok = False
    with pytest.raises(commands.PolicyUnavailable):
        commands.claim_execution(intent.intent_id, "rev-1")


def test_idempotent_prepare_replays_and_rejects_a_changed_revision(gate):
    first = _prepare()
    again = _prepare()
    assert again.intent_id == first.intent_id and again.created is False
    with pytest.raises(commands.IdempotencyConflict):
        _prepare(revision="rev-other")
    # Another principal using the same key gets their own intent.
    other = commands.prepare_command(OP, "application:deploy", "agent-x", "rev-1", "idem-race-0001")
    assert other.intent_id != first.intent_id


def _race(fns):
    barrier = threading.Barrier(len(fns))
    results = [None] * len(fns)

    def run(i, fn):
        barrier.wait()
        try:
            results[i] = fn()
        except Exception as e:  # noqa: BLE001 - collected for assertions
            results[i] = e

    threads = [threading.Thread(target=run, args=(i, fn)) for i, fn in enumerate(fns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


@pytest.mark.parametrize("round_", range(10))
def test_concurrent_approve_deny_expire_yields_one_terminal_state(gate, round_):
    gate.policies.policies = [policy(quorum=1)]
    intent = _prepare(key=f"idem-race-conc-{round_}")
    expired_clock = datetime.now(timezone.utc) + timedelta(hours=5)
    results = _race([
        lambda: commands.cast_vote(A1, intent.intent_id, "approve"),
        lambda: commands.cast_vote(A2, intent.intent_id, "deny"),
        lambda: commands.expire_if_due(intent.intent_id, now=expired_clock),
    ])
    winners = [r for r in results if isinstance(r, commands.ApprovalState) and r.transitioned]
    assert len(winners) == 1, results
    final = commands.get_intent(intent.intent_id)
    assert final.status == winners[0].status
    finals = [d for d in final.row["decisions"] if d["outcome"] in ("approved", "denied", "expired")]
    assert len(finals) == 1


@pytest.mark.parametrize("round_", range(10))
def test_concurrent_votes_count_each_distinct_approver_once(gate, round_):
    gate.policies.policies = [policy(quorum=3)]
    intent = _prepare(key=f"idem-race-votes-{round_}")
    results = _race([lambda a=a: commands.cast_vote(a, intent.intent_id, "approve") for a in (A1, A2, A3, A1)])
    final = commands.get_intent(intent.intent_id)
    assert final.status == "approved"
    assert sorted(final.row["approvers"]) == sorted({A1.principal, A2.principal, A3.principal})
    # The repeated A1 vote is refused either as a duplicate or, if quorum landed first,
    # as not-pending; it is never counted.
    assert sum(isinstance(r, (commands.DuplicateVote, commands.NotPending)) for r in results) == 1
    assert sum(isinstance(r, commands.ApprovalState) and r.transitioned for r in results) == 1


def test_concurrent_claims_yield_one_lease(gate):
    gate.policies.policies = [policy(quorum=1)]
    intent = _prepare()
    commands.cast_vote(A1, intent.intent_id, "approve")
    results = _race([lambda: commands.claim_execution(intent.intent_id, "rev-1") for _ in range(6)])
    leases = [r for r in results if isinstance(r, commands.ExecutionLease)]
    assert len(leases) == 1
    assert all(isinstance(r, commands.ReconcileRequired) for r in results if r is not leases[0])


def test_dispatch_executes_once_and_ambiguous_outcome_needs_reconcile(gate, monkeypatch):
    gate.policies.policies = [policy(quorum=1)]
    calls = []

    def boom(lease):
        calls.append(lease.lease_id)
        raise TimeoutError("provider did not answer")

    monkeypatch.setitem(commands._EXECUTORS, "application:deploy", (boom, lambda payload: "rev-1"))
    intent = _prepare()
    commands.cast_vote(A1, intent.intent_id, "approve")
    with pytest.raises(TimeoutError):
        commands.dispatch(intent.intent_id)
    assert commands.get_intent(intent.intent_id).execution_state == "unknown"

    results = _race([lambda: commands.dispatch(intent.intent_id) for _ in range(4)])
    assert all(isinstance(r, commands.ReconcileRequired) for r in results)
    assert len(calls) == 1

    with pytest.raises(commands.InsufficientRole):
        commands.reconcile_execution(OP, intent.intent_id, "succeeded", detail="saw it")
    row = commands.reconcile_execution(A1, intent.intent_id, "succeeded", detail="SFN execution RUNNING")
    assert row["execution_state"] == "succeeded"
    with pytest.raises(commands.AlreadyClaimed):
        commands.dispatch(intent.intent_id)
    assert len(calls) == 1


def test_definitive_failure_is_terminal_without_reconcile(gate, monkeypatch):
    gate.policies.policies = [policy(mode="auto_approve")]

    def refuse(lease):
        raise commands.DefinitiveFailure("template vanished", status_code=404)

    monkeypatch.setitem(commands._EXECUTORS, "application:deploy", (refuse, lambda payload: "rev-1"))
    intent = _prepare()
    with pytest.raises(commands.DefinitiveFailure):
        commands.dispatch(intent.intent_id)
    assert commands.get_intent(intent.intent_id).execution_state == "failed"
    with pytest.raises(commands.AlreadyClaimed):
        commands.dispatch(intent.intent_id)


def test_cancel_only_by_requester_or_admin(gate):
    intent = _prepare()
    with pytest.raises(commands.Forbidden):
        commands.cancel_command(OP, intent.intent_id)
    assert commands.cancel_command(REQ, intent.intent_id).status == "cancelled"


def test_legacy_queue_row_without_version_is_guarded_too(gate):
    """Rows written by enqueue_approval before this module carry no `version`."""
    now = datetime.now(timezone.utc)
    gate.table.rows["legacy-1"] = {
        "request_id": "legacy-1", "resource_kind": "registry_record:mcp", "resource_id": "rec",
        "action": "publish", "status": "pending", "decisions": [], "requested_by": "alice@example.com",
        "required_role": "OPERATOR", "quorum": 2, "expires_at": (now + timedelta(hours=1)).isoformat(),
    }
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(A1.__class__("alice@example.com", Role.ADMIN), "legacy-1", "approve")
    assert commands.cast_vote(A1, "legacy-1", "approve").status == "pending"
    assert commands.cast_vote(A2, "legacy-1", "approve").status == "approved"
    with pytest.raises(commands.NotDispatchable):
        commands.claim_execution("legacy-1", "")


def test_cas_conditions_hold_on_moto_dynamodb(monkeypatch):
    """The two condition expressions behave on (moto) DynamoDB as the fake assumes."""
    import boto3
    from moto import mock_aws

    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        table = ddb.create_table(
            TableName="approval-requests", KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setattr(commands, "_table", lambda: table)
        assert commands._put_new({"request_id": "x", "version": 1}) is True
        assert commands._put_new({"request_id": "x", "version": 1}) is False
        row = commands._get("x")
        stale = dict(row)
        assert commands._cas(row, 1) is True
        assert commands._cas(stale, 1) is False  # lost the race
        table.put_item(Item={"request_id": "legacy"})
        assert commands._cas({"request_id": "legacy"}, 0) is True
        assert commands._cas({"request_id": "legacy"}, 0) is False


@pytest.mark.parametrize("override", [{"APPROVAL_REQUESTS_TABLE_REGION": "eu-west-1"}, {}])
def test_gate_and_queue_resolve_the_same_approval_table_region(monkeypatch, override):
    """A relocated approval-requests table must not split the gate from the queue."""
    from api.routes import approval_requests, approval_policies
    from core import aws_clients
    from services import approval_policy_engine

    regions = {}
    monkeypatch.setattr(aws_clients, "process_cached", lambda key, build: build())
    monkeypatch.setattr(aws_clients, "resource",
                        lambda svc, region: type("R", (), {"Table": lambda self, name: (name, region)})())
    monkeypatch.setattr(commands.settings, "APPROVAL_REQUESTS_TABLE_NAME", "reqs", raising=False)
    monkeypatch.setattr(commands.settings, "APPROVAL_POLICIES_TABLE_NAME", "pols", raising=False)
    monkeypatch.setattr(commands.settings, "CONTROL_PLANE_TABLE_REGION", "", raising=False)
    monkeypatch.setattr(commands.settings, "AWS_REGION", "us-east-1", raising=False)
    monkeypatch.delenv("APPROVAL_REQUESTS_TABLE_REGION", raising=False)
    for k, v in override.items():
        monkeypatch.setenv(k, v)
    regions["gate"] = commands._table()[1]
    regions["queue"] = approval_requests._table()[1]
    expected = override.get("APPROVAL_REQUESTS_TABLE_REGION", "us-east-1")
    assert regions == {"gate": expected, "queue": expected}
    # Policies follow their own table key.
    monkeypatch.setenv("APPROVAL_POLICIES_TABLE_REGION", "ap-southeast-1")
    assert approval_policy_engine._policies_table()[1] == "ap-southeast-1"
    assert approval_policies._table()[1] == "ap-southeast-1"


@pytest.mark.parametrize("override, expected", [("eu-west-1", "eu-west-1"), ("", "us-east-1")])
def test_registry_enqueue_writes_to_the_same_approval_table_region(monkeypatch, override, expected):
    import services.agent_registry_client as arc
    from core import aws_clients

    seen = []

    class _T:
        def put_item(self, **kw):
            return {}

    monkeypatch.setattr(aws_clients, "resource",
                        lambda svc, region: seen.append(region) or type("R", (), {"Table": lambda self, n: _T()})())
    monkeypatch.setattr(arc.settings, "APPROVAL_REQUESTS_TABLE_NAME", "reqs", raising=False)
    monkeypatch.setattr(arc.settings, "CONTROL_PLANE_TABLE_REGION", "", raising=False)
    monkeypatch.setattr(arc.settings, "AWS_REGION", "us-east-1", raising=False)
    monkeypatch.delenv("APPROVAL_REQUESTS_TABLE_REGION", raising=False)
    if override:
        monkeypatch.setenv("APPROVAL_REQUESTS_TABLE_REGION", override)
    arc.enqueue_approval(record={"recordId": "r", "recordArn": "", "displayName": "d"},
                         kind="mcp", requested_by="alice@example.com")
    assert seen == [expected]


# ─── canonical principal (lane B secure.access.canonical_principal) ───────────────────

SUB_A = "a1B2c3D4-0000-4000-8000-00000000000a"
SUB_A_LOWER = SUB_A.lower()


def test_opaque_subjects_differing_only_in_case_stay_distinct(gate):
    assert commands.normalize_principal(SUB_A) != commands.normalize_principal(SUB_A_LOWER)
    # idempotency: same key, two subjects -> two intents, never a replay of the other's
    i1 = commands.prepare_command(Actor(SUB_A, Role.OPERATOR), "application:deploy", "agent-x", "rev-1", "idem-sub-0001")
    i2 = commands.prepare_command(Actor(SUB_A_LOWER, Role.OPERATOR), "application:deploy", "agent-x", "rev-1", "idem-sub-0001")
    assert i1.intent_id != i2.intent_id and i2.created is True
    # votes: the case-variant subject is a different person (not self-approval) and
    # counts as a separate distinct approver
    state = commands.cast_vote(Actor(SUB_A_LOWER, Role.ADMIN), i1.intent_id, "approve")
    assert state.approvals == (SUB_A_LOWER,)
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(Actor(SUB_A, Role.ADMIN), i1.intent_id, "approve")


def test_mixed_case_email_is_one_principal_everywhere(gate):
    intent = commands.prepare_command(Actor("  Alice@Example.COM ", Role.OPERATOR),
                                      "application:deploy", "agent-x", "rev-1", "idem-mail-0001")
    assert intent.requested_by == "alice@example.com"
    again = commands.prepare_command(Actor("alice@example.com", Role.OPERATOR),
                                     "application:deploy", "agent-x", "rev-1", "idem-mail-0001")
    assert again.intent_id == intent.intent_id and again.created is False
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(Actor("ALICE@example.com (dev-auth, unverified)", Role.ADMIN), intent.intent_id, "approve")
    commands.cast_vote(Actor("Bob@Example.com", Role.ADMIN), intent.intent_id, "approve")
    with pytest.raises(commands.DuplicateVote):
        commands.cast_vote(Actor("bob@example.com", Role.ADMIN), intent.intent_id, "approve")


def test_gate_and_secret_owner_agree_on_the_requester():
    """The deploy executor passes lease.requested_by as B's secret owner; both sides must
    spell the requester identically."""
    from secure.access import canonical_principal

    for raw in ("  Alice@Example.COM ", SUB_A, "dev-auth"):
        assert commands.normalize_principal(raw) == canonical_principal(raw)


# ─── legacy rows from before canonical identities fail closed ─────────────────────────

SUB_MIXED = "AbC-subject-0001"


def _legacy_row(gate, rid, requested_by, **over):
    now = datetime.now(timezone.utc)
    row = {
        "request_id": rid, "resource_kind": "application", "resource_id": "agent-x", "action": "deploy",
        "status": "pending", "decisions": [], "requested_by": requested_by, "required_role": "ADMIN",
        "quorum": 1, "expires_at": (now + timedelta(hours=1)).isoformat(), "version": 1,
        "command_action": "application:deploy", "command_revision": "rev-1", "idempotency_key": "idem-legacy-0001",
        "execution_state": "none", "policy_fingerprint": "x",
    }
    row.update(over)
    gate.table.rows[rid] = row
    return row


def test_new_intents_carry_the_identity_marker(gate):
    intent = _prepare()
    assert intent.row["identity_semantics_version"] == commands.IDENTITY_SEMANTICS_VERSION


def test_legacy_lowercased_subject_cannot_self_approve_execute_or_replay(gate):
    # Stored under the OLD rule: the opaque subject was lowercased.
    _legacy_row(gate, "legacy-sub", SUB_MIXED.lower())
    requester = Actor(SUB_MIXED, Role.ADMIN)  # the same person, verified, case-preserved
    with pytest.raises(commands.RequiresNewApproval):
        commands.cast_vote(requester, "legacy-sub", "approve")
    with pytest.raises(commands.RequiresNewApproval):
        commands.cast_vote(A1, "legacy-sub", "approve")  # nobody can vote it through
    with pytest.raises(commands.RequiresNewApproval):
        commands.cancel_command(Actor(SUB_MIXED, Role.OPERATOR), "legacy-sub")
    gate.table.rows["legacy-sub"]["status"] = "approved"
    with pytest.raises(commands.RequiresNewApproval):
        commands.claim_execution("legacy-sub", "rev-1")
    assert gate.table.rows["legacy-sub"]["execution_state"] == "none"
    # replay: same principal/key/command maps to the legacy id only under the old
    # spelling; force that collision and the replay refuses.
    rid = commands.intent_id_for(SUB_MIXED, "application:deploy", "agent-x", "idem-legacy-0002")
    _legacy_row(gate, rid, SUB_MIXED.lower(), idempotency_key="idem-legacy-0002")
    with pytest.raises(commands.RequiresNewApproval):
        commands.prepare_command(Actor(SUB_MIXED, Role.OPERATOR), "application:deploy", "agent-x", "rev-1",
                                 "idem-legacy-0002")
    # an ADMIN can still cancel it (no identity comparison needed)
    gate.table.rows["legacy-sub"]["status"] = "pending"
    assert commands.cancel_command(A1, "legacy-sub").status == "cancelled"


def test_legacy_row_with_an_opaque_recorded_voter_fails_closed(gate):
    _legacy_row(gate, "legacy-voter", "alice@example.com", quorum=2, approvers=["abc-sub"],
                decisions=[{"by": "abc-sub", "outcome": "approved", "provenance": "recorded"}])
    with pytest.raises(commands.RequiresNewApproval):
        commands.cast_vote(Actor("ABC-sub", Role.ADMIN), "legacy-voter", "approve")


def test_legacy_email_rows_and_registry_rows_still_work(gate):
    _legacy_row(gate, "legacy-mail", "Alice@Example.com")
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(Actor("alice@example.com", Role.ADMIN), "legacy-mail", "approve")
    assert commands.cast_vote(A1, "legacy-mail", "approve").status == "approved"
    # enqueue_approval-style registry row (no marker, email requester)
    _legacy_row(gate, "legacy-reg", "carol@example.com", resource_kind="registry_record:mcp",
                command_action=None, version=None)
    assert commands.cast_vote(A1, "legacy-reg", "approve").status == "approved"
    # ... but one with no verified requester ("unknown") cannot be judged: fail closed
    _legacy_row(gate, "legacy-unknown", "unknown", resource_kind="registry_record:mcp", command_action=None)
    with pytest.raises(commands.RequiresNewApproval):
        commands.cast_vote(A1, "legacy-unknown", "approve")


def test_new_case_distinct_subjects_remain_valid(gate):
    i1 = commands.prepare_command(Actor(SUB_MIXED, Role.OPERATOR), "application:deploy", "agent-x", "rev-1", "idem-new-0001")
    # a case-variant subject on a NEW (marked) row is a different, valid voter ...
    state = commands.cast_vote(Actor(SUB_MIXED.lower(), Role.ADMIN), i1.intent_id, "approve")
    assert state.approvals == (SUB_MIXED.lower(),)  # counted (quorum=2 here)
    # ... and the exact subject is still recognised as the requester
    i2 = commands.prepare_command(Actor(SUB_MIXED, Role.OPERATOR), "application:deploy", "agent-x", "rev-1", "idem-new-0002")
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(Actor(SUB_MIXED, Role.ADMIN), i2.intent_id, "approve")
