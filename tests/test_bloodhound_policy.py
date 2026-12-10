"""BloodHound policy (1.33.0): scopes/methods, Q1-Q12 catalogue,
domain/DC validation, forbidden shapes, deep confirmation."""
import pytest

from scanner.bloodhound_policy import (
    BLOODHOUND_SCOPES, DEFAULT_QUESTIONS, QUESTIONS, SCOPE_METHODS,
    ip_is_private, normalise_questions, sensitive_questions,
    validate_bloodhound_request, validate_dc_private,
    validate_domain_name, validate_readonly_cypher)

GUID = "12345678-1234-1234-1234-123456789abc"


def test_scope_method_map():
    assert BLOODHOUND_SCOPES == ("dc_only", "standard", "deep")
    assert SCOPE_METHODS == {"dc_only": "DCOnly",
                             "standard": "Default", "deep": "All"}


def test_question_catalogue():
    assert list(QUESTIONS) == [f"Q{i}" for i in range(1, 13)]
    assert QUESTIONS["Q1"]["min_scope"] == "standard"
    assert QUESTIONS["Q1"]["sensitive"] is True
    assert QUESTIONS["Q4"]["min_scope"] == "dc_only"
    assert QUESTIONS["Q6"]["sensitive"] is False
    assert QUESTIONS["Q11"]["min_scope"] == "deep"
    assert DEFAULT_QUESTIONS == ("Q6", "Q7", "Q12")
    assert sensitive_questions(["Q6", "Q4"]) == ["Q4"]
    assert normalise_questions(None) == ["Q6", "Q7", "Q12"]
    assert normalise_questions("q4, Q5") == ["Q4", "Q5"]
    with pytest.raises(ValueError):
        normalise_questions(["Q99"])


def test_domain_validation():
    assert validate_domain_name("Corp.Local.") == "corp.local"
    for bad in ("", "not a domain", "-bad.local", "a..b", GUID):
        with pytest.raises(ValueError):
            validate_domain_name(bad)
    with pytest.raises(ValueError, match="Azure"):
        validate_domain_name(GUID)


def test_dc_private_validation():
    assert ip_is_private("192.168.1.10")
    assert ip_is_private("10.0.0.5")
    assert not ip_is_private("8.8.8.8")
    assert not ip_is_private("127.0.0.1")
    assert validate_dc_private("192.168.1.10") == "192.168.1.10"
    assert validate_dc_private(
        "dc1.corp.local",
        resolver=lambda h: ["192.168.1.10"]) == "192.168.1.10"
    with pytest.raises(ValueError):
        validate_dc_private("8.8.8.8")
    with pytest.raises(ValueError):
        validate_dc_private("dc.example.com",
                            resolver=lambda h: ["93.184.216.34"])
    with pytest.raises(ValueError):
        validate_dc_private("dc.corp.local", resolver=lambda h: [])


def test_forbidden_shapes():
    for opts in ({"method": "All"}, {"flags": ["--zip"]},
                 {"cypher": "MATCH (n) RETURN n"},
                 {"azure": True}, {"tenant_id": GUID},
                 {"hash": "aad3b435"}, {"argv": ["x"]},
                 {"note": "CREATE (n)"}):
        with pytest.raises(ValueError):
            validate_bloodhound_request(
                {"scope": "dc_only", **opts}, "corp.local")


def test_question_scope_mismatch_names_required_collect():
    with pytest.raises(ValueError, match="standard"):
        validate_bloodhound_request(
            {"scope": "dc_only", "questions": ["Q1"]}, "corp.local")
    with pytest.raises(ValueError, match="deep"):
        validate_bloodhound_request(
            {"scope": "standard", "questions": ["Q11"]}, "corp.local")


def test_deep_confirmation_exact_domain():
    with pytest.raises(ValueError, match="confirmation"):
        validate_bloodhound_request(
            {"scope": "deep", "questions": ["Q11"]}, "corp.local")
    with pytest.raises(ValueError):
        validate_bloodhound_request(
            {"scope": "deep", "questions": ["Q11"],
             "bloodhound_confirmed": True,
             "bloodhound_confirm_domain": "other.local"}, "corp.local")
    out = validate_bloodhound_request(
        {"scope": "deep", "questions": ["Q11"],
         "bloodhound_confirmed": True,
         "bloodhound_confirm_domain": "Corp.Local"}, "corp.local")
    assert out["collection_method"] == "All"
    assert out["bloodhound_confirmed"] is True


def test_normalised_options_strip_secrets():
    out = validate_bloodhound_request(
        {"scope": "standard", "questions": ["Q1"],
         "username": "reader", "password": "s3cret",
         "credential": {"username": "reader", "password": "s3cret"}},
        "corp.local")
    assert out["collection_method"] == "Default"
    assert "s3cret" not in str(out)
    assert "password" not in out


def test_readonly_cypher():
    assert validate_readonly_cypher("MATCH (n) RETURN n")
    for bad in ("CREATE (n)", "MATCH (n) DELETE n", "MERGE (n)",
                "MATCH (n) SET n.x=1"):
        with pytest.raises(ValueError):
            validate_readonly_cypher(bad)
