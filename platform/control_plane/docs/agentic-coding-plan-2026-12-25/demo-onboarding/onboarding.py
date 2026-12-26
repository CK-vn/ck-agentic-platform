"""Synthetic customer onboarding API for the Agentic Coding rehearsal. Fake data only.

`create_onboarding` returns (status, body). The baseline accepts any request. The rehearsal
task adds the organisation's validation standard: a rejected request returns 400 with
{"errors": [names of the invalid fields]}.
"""


def create_onboarding(payload):
    return 201, {"name": payload.get("name"), "email": payload.get("email")}
