from services import govern_coding_kiro as kiro


def test_readback_matches_the_configured_profile_even_after_an_empty_page(monkeypatch):
    monkeypatch.setenv("CK_CODING_KIRO_REGION", "eu-central-1")
    monkeypatch.setenv("CK_CODING_KIRO_PROFILE_ID", "example-profile")
    pages = {
        None: {"resources": [], "nextToken": "next"},
        "next": {"resources": [
            {"associatedScopes": [{"scopeType": "PROFILE", "scopeId": "other"}], "enforcingRevision": 13},
            {"associatedScopes": [{"scopeType": "PROFILE", "scopeId": "example-profile"}],
             "latestRevision": 7, "enforcingRevision": 6},
        ]},
    }
    calls = []

    def page(region, cursor):
        calls.append((region, cursor))
        return pages[cursor]

    monkeypatch.setattr(kiro, "_page", page)
    evidence = kiro.read_kiro_enterprise_policy()
    assert calls == [("eu-central-1", None), ("eu-central-1", "next")]
    assert evidence["state"] == "observed"
    assert evidence["enforcing_revision"] == 6
