"""Run the deployment state machine of `modules/step_functions/main.tf` against moto.

The definition is read from the Terraform source and its DynamoDB updates (expressions and
conditions included) are sent to the test tables, so a completion that would be refused in AWS
is refused here. CodeBuild and S3 are stubs; each test says how they answer.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from secure_alt_deploy_world import ACCOUNT, REGION

MODULES = Path(__file__).resolve().parents[2] / "infrastructure" / "modules"
VARIABLES = {"var.deployments_table_name": "deployments", "var.application_catalog_table_name": "catalog",
             "var.codebuild_project_name": "builds", "var.state_backend_bucket_name": "state"}
_TOKEN = re.compile(r'\s+|#[^\n]*|("(?:\\.|[^"\\])*")|([{}\[\](),=])|([^\s{}\[\](),="#]+)')


def _parse(tokens):
    token = tokens.pop()
    if token == "{":
        out = {}
        while tokens[-1] != "}":
            key = tokens.pop()
            if key == ",":
                continue
            assert tokens.pop() == "=", key
            out[json.loads(key) if key.startswith('"') else key] = _parse(tokens)
        tokens.pop()
        return out
    if token == "[":
        items = []
        while tokens[-1] != "]":
            if tokens[-1] == ",":
                tokens.pop()
                continue
            items.append(_parse(tokens))
        tokens.pop()
        return items
    if token.startswith('"'):
        return json.loads(token)
    if token in ("true", "false", "null"):
        return json.loads(token)
    if token in VARIABLES:
        return VARIABLES[token]
    return float(token) if "." in token else int(token)


def definition():
    text = (MODULES / "step_functions" / "main.tf").read_text()
    body = text[text.index("definition = jsonencode(") + len("definition = jsonencode("):]
    tokens = [m.group(m.lastindex) for m in _TOKEN.finditer(body) if m.lastindex]
    return _parse(tokens[::-1])


def _path(data, path):
    for part in re.findall(r"[^.\[\]]+", path.lstrip("$")):
        data = data[int(part)] if isinstance(data, list) else data[part]
    return data


def _split(args):
    parts, depth, quote, current = [], 0, False, ""
    for i, ch in enumerate(args):
        if ch == "'" and args[i - 1] != "\\":
            quote = not quote
        elif not quote:
            depth += ch == "("
            depth -= ch == ")"
        if ch == "," and not quote and not depth:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    return parts + [current.strip()]


def _evaluate(expression, data, context):
    if expression.startswith("$$."):
        return _path(context, expression[3:])
    if expression.startswith("$"):
        return _path(data, expression)
    if expression in ("true", "false"):
        return expression == "true"
    if expression.startswith("'"):
        return expression[1:-1]
    name, args = expression[:-1].split("(", 1)
    values = [_evaluate(a, data, context) for a in _split(args)]
    if name == "States.Format":
        out = values[0]
        for v in values[1:]:
            out = out.replace("{}", str(v), 1)
        return out
    if name == "States.Array":
        return values
    if name == "States.StringToJson":
        return json.loads(values[0])
    if name == "States.JsonMerge":
        return {**values[0], **values[1]}
    raise AssertionError(expression)


def _render(node, data, context):
    if isinstance(node, list):
        return [_render(n, data, context) for n in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for key, value in node.items():
        if key.endswith(".$"):
            out[key[:-2]] = _evaluate(value, data, context)
        else:
            out[key] = _render(value, data, context)
    return out


class TaskError(Exception):
    def __init__(self, name):
        super().__init__(name)
        self.name = name


def _matches(choice, data):
    if "And" in choice:
        return all(_matches(c, data) for c in choice["And"])
    try:
        value, present = _path(data, choice["Variable"]), True
    except (KeyError, IndexError, TypeError):
        value, present = None, False
    if "IsPresent" in choice:
        return present == choice["IsPresent"]
    assert present, choice
    return value == choice.get("StringEquals", choice.get("BooleanEquals"))


class Execution:
    """One run. `build`: the CodeBuild status, or `start=<error>` / `poll=<error>` for the two calls
    that can fail without saying whether a build runs. `fail`: {state name: error name}."""

    def __init__(self, sent, *, build="SUCCEEDED", start=None, poll=None, fail=None, name="x"):
        self.data, self.build, self.start, self.poll = json.loads(json.dumps(sent)), build, start, poll
        self.fail = fail or {}
        self.arn = f"arn:aws:states:{REGION}:{ACCOUNT}:execution:x:{name}"
        self.visited, self.builds, self.status, self.next = [], 0, None, None

    def _task(self, name, state, params):
        if name in self.fail:
            raise TaskError(self.fail[name])
        resource = state["Resource"].split(":states:::", 1)[1]
        if resource == "dynamodb:getItem":
            return {}
        if resource == "dynamodb:updateItem":
            try:
                boto3.client("dynamodb", region_name=REGION).update_item(**params)
            except ClientError as exc:
                raise TaskError("DynamoDB." + exc.response["Error"]["Code"]) from exc
            return {}
        if resource == "codebuild:startBuild":
            if self.start:
                raise TaskError(self.start)
            self.builds += 1
            return {"Build": {"Id": f"builds:{self.builds}"}}
        if resource == "aws-sdk:codebuild:batchGetBuilds":
            if self.poll:
                raise TaskError(self.poll)
            return {"Builds": [{"BuildStatus": self.build}]}
        assert resource == "aws-sdk:s3:getObject", resource
        return {}

    def run(self, until=None):
        """Run to the end, or stop before the state `until` (call again to resume)."""
        machine = definition()
        name = self.next or machine["StartAt"]
        context = {"Execution": {"Id": self.arn}, "State": {"EnteredTime": "2026-12-24T00:00:00Z"}}
        while True:
            if name == until:
                self.next = name
                return self
            state = machine["States"][name]
            self.visited.append(name)
            assert len(self.visited) < 60, self.visited
            kind = state["Type"]
            if kind in ("Fail", "Succeed"):
                self.status = "FAILED" if kind == "Fail" else "SUCCEEDED"
                return self
            if kind == "Choice":
                name = next((c["Next"] for c in state["Choices"] if _matches(c, self.data)), state.get("Default"))
                continue
            if kind == "Wait":
                name = state["Next"]
                continue
            try:
                result = _render(state["Parameters"], self.data, context) if "Parameters" in state else self.data
                if kind == "Task":
                    result = self._task(name, state, result)
            except TaskError as error:
                catch = next((c for c in state.get("Catch", [])
                              if error.name in c["ErrorEquals"] or "States.ALL" in c["ErrorEquals"]), None)
                if catch is None:
                    self.status = "FAILED"
                    return self
                if catch.get("ResultPath", "$") is not None:
                    self.data[catch["ResultPath"][2:]] = {"Error": error.name}
                name = catch["Next"]
                continue
            target = state.get("ResultPath", "$")
            if target == "$":
                self.data = result
            elif target is not None:
                self.data[target[2:]] = result
            if state.get("OutputPath"):
                self.data = _path(self.data, state["OutputPath"])
            if state.get("End"):
                self.status = "SUCCEEDED"
                return self
            name = state["Next"]
