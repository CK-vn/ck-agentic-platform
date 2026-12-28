import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, call

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from secure.contracts import IntegrationBinding
from services.govern_coding_decisions import read_model_decisions
from services.govern_coding_gateway import CodingBinding

REGION = "us-east-1"
ACCOUNT = "000000000000"
LOG_GROUP = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/aws/ecs/bank-pilot/litellm"
STREAM = f"litellm/litellm/{'1' * 32}"
START = datetime(2026, 12, 28, 10, tzinfo=UTC)
END = START + timedelta(hours=1)
OBSERVED = "2026-12-28T10:05:00Z"
SESSION = "00000000000040008000000000000001"
OTHER_SESSION = "00000000000040008000000000000002"
REQUEST = "00000000000040008000000000000003"
EVENT = "00000000000040008000000000000004"
SECOND_EVENT = "00000000000040008000000000000005"
CANARY = "synthetic-payload-canary"


@pytest.fixture
def verified_binding():
    return IntegrationBinding.create(
        gateway_id="bank-pilot", gateway_endpoint="https://gateway.bank.example", region=REGION,
        cluster_arn=f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/bank",
        service_arn=f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/bank/litellm",
        config_parameter_arn=f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/bank/litellm",
        master_secret_arn=f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:bank/litellm",
        verified_at=START,
    )


@pytest.fixture
def context(verified_binding):
    binding = CodingBinding(
        session_id=SESSION, developer="dev@bank.example", harness="claude-code",
        integration_id=verified_binding.id, gateway_id=verified_binding.gateway_id,
        gateway_endpoint=verified_binding.gateway_endpoint, key_alias="reserved-key",
        model="bank-claude", reserved_at=START.isoformat(),
    )
    return {
        "verified_binding": verified_binding, "binding": binding, "session_id": SESSION,
        "guardrail_revision": 3, "authorized_log_groups": {verified_binding.id: LOG_GROUP},
        "start": START, "end": END,
    }


def _fields(context, **overrides):
    return {
        "event": "ck.coding.model_decision",
        "event_id": EVENT,
        "request_id": REQUEST,
        "integration_id": context["binding"].integration_id,
        "session_id": SESSION,
        "observed_at": OBSERVED,
        "guardrail_revision": 3,
        "model_alias": "bank-claude",
        "decision": "allow",
        "reason_code": "ck_guardrail_allowed",
        **overrides,
    }


def _row(context, **overrides):
    return {"logStreamName": STREAM, "message": json.dumps(_fields(context, **overrides))}


def _client(*responses):
    client = Mock()
    client.filter_log_events.side_effect = responses
    return client, Mock(return_value=client)


def test_reads_multiple_pages_and_deduplicates_server_event_ids(context):
    allow = _row(context)
    deny = _row(context, event_id=SECOND_EVENT, decision="deny", reason_code="ck_guardrail_blocked")
    client, factory = _client(
        {"events": [allow], "nextToken": "second-page"},
        {"events": [], "nextToken": "empty-page-continues"},
        {"events": [allow, deny]},
    )

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "complete" and result.source_readable and result.scan_exhausted
    assert result.next_cursor is None and result.reason is None
    assert [item["event_id"] for item in result.items] == [EVENT, SECOND_EVENT]
    assert [item["decision"] for item in result.items] == ["allow", "deny"]
    integration = context["binding"].integration_id
    expected = {
        "logGroupIdentifier": LOG_GROUP,
        "logStreamNamePrefix": "litellm/litellm/",
        "filterPattern": (
            '{ ($.event = "ck.coding.model_decision")'
            f' && ($.session_id = "{SESSION}") && ($.integration_id = "{integration}") }}'
        ),
        "startTime": int(START.timestamp() * 1000),
        "endTime": int(END.timestamp() * 1000),
        "limit": 100,
        "unmask": False,
    }
    factory.assert_called_once_with(REGION)
    assert client.filter_log_events.call_args_list == [
        call(**expected), call(**expected, nextToken="second-page"),
        call(**expected, nextToken="empty-page-continues"),
    ]


def test_rechecks_session_integration_alias_revision_and_ecs_stream(context):
    deny = {"decision": "deny", "reason_code": "ck_guardrail_blocked"}
    _, factory = _client({"events": [
        _row(context, **deny, session_id=OTHER_SESSION),
        _row(context, **deny, integration_id="sec-0123456789abcdef"),
        _row(context, **deny, model_alias="unapproved-alias"),
        _row(context, **deny, guardrail_revision=4),
        {**_row(context, **deny), "logStreamName": f"operator/test/{'1' * 32}"},
        {**_row(context, **deny), "logStreamName": "litellm/litellm/arbitrary-stream"},
        _row(context, **deny, event="ck.coding.something_else"),
        _row(context, **deny, observed_at=(START - timedelta(seconds=1)).isoformat()),
        _row(context, **deny, observed_at=END.isoformat()),
        _row(context),
    ]})

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "complete" and len(result.items) == 1
    assert result.items[0]["decision"] == "allow"


@pytest.mark.parametrize("overrides", [
    {"event_id": CANARY}, {"request_id": CANARY}, {"request_id": 12}, {"request_id": None},
    {"observed_at": "2026-02-31T10:00:01Z"}, {"observed_at": "2026-12-28T10:05:00"},
    {"observed_at": "2026-12-28T11:05:00+01:00"},
    {"guardrail_revision": "3"}, {"guardrail_revision": 3.0},
    {"decision": "observe"}, {"decision": {"nested": CANARY}}, {"reason_code": CANARY},
    {"reason_code": ["ck_guardrail_allowed"]}, {"reason_code": "ck_guardrail_unavailable"},
    {"decision": "deny", "reason_code": "ck_guardrail_allowed"},
])
def test_rejects_malformed_or_inconsistent_event_fields(context, overrides):
    _, factory = _client({"events": [_row(context, **overrides)]})

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unknown" and result.source_readable and result.scan_exhausted
    assert result.reason == "decisions_not_observed" and not result.items


def test_rejects_malformed_json_and_non_event_log_lines(context):
    event_json = json.dumps(_fields(context))
    missing_ids = _fields(context)
    del missing_ids["event_id"]
    del missing_ids["request_id"]
    messages = [
        CANARY, "[]", f"INFO gateway {event_json}", event_json[:-1],
        event_json[:-1] + f', "session_id": "{SESSION}"' + "}",
        event_json[:-1] + ', "metadata": NaN}',
        json.dumps(missing_ids),
        "x" * 8193,
        "[" * 2000 + "]" * 2000,
    ]
    _, factory = _client({"events": [
        None, {"message": event_json}, {"logStreamName": STREAM, "message": missing_ids},
        *[{"logStreamName": STREAM, "message": message} for message in messages],
    ]})

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unknown" and result.source_readable and result.scan_exhausted
    assert not result.items


def test_returns_fail_closed_deny_with_allowlisted_metadata_only(context, caplog):
    deny = _row(
        context, decision="deny", reason_code="ck_guardrail_unavailable",
        prompt=CANARY, source=CANARY, payload={"tool": CANARY}, api_key=CANARY, key_hash=CANARY,
        owner=CANARY, user=CANARY, device_id=CANARY, policy_version=CANARY, type=CANARY,
    )
    _, factory = _client({"events": [
        {**deny, "eventId": CANARY, "ingestionTime": CANARY},
        _row(context, decision="deny", reason_code=CANARY),
    ]})

    result = read_model_decisions(**context, logs_client=factory)

    assert result.items == ({
        "event_id": EVENT, "type": "ck.coding.model_decision", "source": "gateway_decision",
        "request_id": REQUEST, "integration_id": context["binding"].integration_id, "session_id": SESSION,
        "observed_at": "2026-12-28T10:05:00+00:00", "guardrail_revision": 3,
        "model_alias": "bank-claude", "decision": "deny", "reason_code": "ck_guardrail_unavailable",
    },)
    assert CANARY not in repr(result) and CANARY not in caplog.text


def test_readable_empty_source_keeps_decision_coverage_unknown(context):
    _, factory = _client({"events": []})

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unknown" and result.reason == "decisions_not_observed"
    assert result.source_readable and result.scan_exhausted
    assert not result.items and result.next_cursor is None


@pytest.mark.parametrize("overrides, state, reason", [
    ({"binding": None}, "unknown", "decision_binding_unverified"),
    ({"verified_binding": None}, "unknown", "decision_binding_unverified"),
    ({"session_id": OTHER_SESSION}, "unknown", "decision_binding_mismatch"),
    ({"guardrail_revision": None}, "unknown", "decision_guardrail_revision_unknown"),
    ({"guardrail_revision": True}, "unknown", "decision_guardrail_revision_unknown"),
    ({"authorized_log_groups": {"sec-0123456789abcdef": LOG_GROUP}}, "not_configured",
     "decision_log_group_not_authorized"),
    ({"start": START.replace(tzinfo=None)}, "unknown", "decision_window_invalid"),
    ({"end": START + timedelta(days=31)}, "unknown", "decision_window_invalid"),
    ({"end": START}, "unknown", "decision_window_invalid"),
    ({"cursor": "broken\nnext-token"}, "unknown", "decision_cursor_invalid"),
])
def test_missing_or_invalid_context_never_creates_a_logs_client(context, overrides, state, reason):
    factory = Mock()

    result = read_model_decisions(**{**context, **overrides}, logs_client=factory)

    assert result.state == state and result.reason == reason
    assert not result.items and not result.source_readable and not result.scan_exhausted
    factory.assert_not_called()


def test_unverified_or_changed_gateway_cannot_read_the_configured_source(context):
    factory = Mock()
    original = context["verified_binding"]
    for changes, reason in (
        ({"verified_at": None}, "decision_binding_unverified"),
        ({"gateway_endpoint": "https://replacement.bank.example"}, "decision_binding_mismatch"),
    ):
        context["verified_binding"] = original.updated(**changes)
        result = read_model_decisions(**context, logs_client=factory)
        assert result.state == "unknown" and result.reason == reason
    factory.assert_not_called()


def test_invalid_pinned_model_alias_cannot_start_a_read(context):
    context["binding"] = replace(context["binding"], model='untrusted"alias')
    factory = Mock()

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unknown" and result.reason == "decision_model_alias_invalid"
    factory.assert_not_called()


@pytest.mark.parametrize("group, reason", [
    ({"arn": LOG_GROUP}, "decision_log_group_invalid"),
    ("/aws/ecs/bank-pilot/litellm", "decision_log_group_invalid"),
    (f"{LOG_GROUP}:*", "decision_log_group_invalid"),
    (LOG_GROUP.replace(REGION, "us-east-2"), "decision_log_group_outside_binding"),
    (LOG_GROUP.replace(ACCOUNT, "000000000001"), "decision_log_group_outside_binding"),
    (LOG_GROUP.replace("arn:aws:", "arn:aws-us-gov:"), "decision_log_group_outside_binding"),
])
def test_authorized_group_must_be_an_exact_arn_in_the_binding_account_and_region(context, group, reason):
    context["authorized_log_groups"] = {context["binding"].integration_id: group}
    factory = Mock()

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unavailable" and result.reason == reason
    assert not result.source_readable
    factory.assert_not_called()


def test_preserves_cursor_at_the_page_bound_and_resumes_the_same_query(context):
    client, factory = _client(
        *[{"events": [_row(context)], "nextToken": f"page-{index}"} for index in range(1, 6)],
        {"events": [_row(context, event_id=SECOND_EVENT)]},
    )

    first = read_model_decisions(**context, logs_client=factory)
    assert first.state == "partial" and first.reason == "decision_page_limit_reached"
    assert first.source_readable and not first.scan_exhausted
    assert first.next_cursor == "page-5" and len(first.items) == 1
    assert client.filter_log_events.call_count == 5

    resumed = read_model_decisions(**context, logs_client=factory, cursor=first.next_cursor)

    assert resumed.state == "complete" and resumed.scan_exhausted and resumed.next_cursor is None
    assert [item["event_id"] for item in resumed.items] == [SECOND_EVENT]
    assert client.filter_log_events.call_args == call(
        **client.filter_log_events.call_args_list[0].kwargs, nextToken="page-5",
    )


@pytest.mark.parametrize("error", [
    ClientError({"Error": {"Code": "AccessDeniedException", "Message": CANARY}}, "FilterLogEvents"),
    EndpointConnectionError(endpoint_url=f"https://{CANARY}.example"),
    TimeoutError(CANARY),
])
def test_unavailable_source_never_exports_backend_exception(context, caplog, error):
    _, factory = _client(error)

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unavailable" and result.reason == "decision_log_unavailable"
    assert not result.source_readable and not result.scan_exhausted and not result.items
    assert result.next_cursor is None and CANARY not in repr(result) and CANARY not in caplog.text


def test_unavailable_client_factory_has_the_same_failure_state(context):
    factory = Mock(side_effect=TimeoutError)
    assert read_model_decisions(**context, logs_client=factory).state == "unavailable"


def test_failed_later_page_keeps_verified_items_and_retry_cursor(context):
    _, factory = _client({"events": [_row(context)], "nextToken": "retry-page"}, TimeoutError(CANARY))

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "partial" and result.reason == "decision_log_unavailable"
    assert result.source_readable and not result.scan_exhausted
    assert result.next_cursor == "retry-page" and len(result.items) == 1


@pytest.mark.parametrize("page", [
    None, {}, {"events": "invalid"}, {"events": [None] * 101},
    {"events": [], "nextToken": ["invalid"]}, {"events": [], "nextToken": ""},
])
def test_malformed_log_page_cannot_be_reported_as_a_readable_empty_source(context, page):
    _, factory = _client(page)

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "unavailable" and result.reason == "decision_log_page_invalid"
    assert not result.source_readable and not result.scan_exhausted and not result.items


def test_repeated_cloudwatch_cursor_stops_with_an_incomplete_read(context):
    client, factory = _client(
        {"events": [_row(context)], "nextToken": "page-2"},
        {"events": [_row(context, event_id=SECOND_EVENT)], "nextToken": "page-2"},
    )

    result = read_model_decisions(**context, logs_client=factory)

    assert result.state == "partial" and result.reason == "decision_log_page_invalid"
    assert result.source_readable and not result.scan_exhausted
    assert result.next_cursor == "page-2"
    assert [item["event_id"] for item in result.items] == [EVENT]
    assert client.filter_log_events.call_count == 2
