"""NetExec policy tests (1.32.0): tiers, confirmation gate, preset
catalogue, forbidden flags/modules, spray defaults. Stdlib policy
only — no DB, no binary, no network."""
import pytest

from scanner.netexec_policy import (
    ALLOWED_MODULES, FORBIDDEN_FLAGS, FORBIDDEN_MODULES, NETEXEC_MODES,
    PRESETS, PRESET_TIER, validate_netexec_request,
)

TARGETS = ["192.168.1.10"]


def test_modes_and_preset_catalogue_shape():
    assert NETEXEC_MODES == ("check", "prove", "full")
    assert list(PRESETS) == [f"P{i}" for i in range(1, 11)]
    for pid, spec in PRESETS.items():
        assert spec["name"] and spec["risk"]
        assert spec["tier"] in NETEXEC_MODES
        assert PRESET_TIER[pid] == spec["tier"]
        assert spec["protocols"]
        assert isinstance(spec["needs_credential"], bool)
    assert PRESET_TIER["P6"] == "full"
    assert PRESET_TIER["P1"] == "check"


def test_check_preset_needs_no_confirmation():
    out = validate_netexec_request(
        {"presets": ["P1", "P8"], "tier": "check"}, TARGETS)
    assert out["presets"] == ["P1", "P8"]
    assert out["gfail_limit"] == 3
    assert out["ufail_limit"] == 3
    assert out["fail_limit"] == 10


def test_preset_tier_above_run_tier_refused():
    with pytest.raises(ValueError, match="needs the prove tier"):
        validate_netexec_request(
            {"presets": ["P3"], "tier": "check", "username": "alice"},
            TARGETS)
    with pytest.raises(ValueError, match="needs the full tier"):
        validate_netexec_request(
            {"presets": ["P6"], "tier": "prove", "confirmed": True,
             "confirm_target": TARGETS[0], "user_list": ["alice"],
             "spray_passwords": ["Password1"]}, TARGETS)


def test_prove_and_full_need_confirmation_naming_a_target():
    base = {"presets": ["P5"], "tier": "prove", "username": "alice"}
    with pytest.raises(ValueError, match="confirm"):
        validate_netexec_request(base, TARGETS)
    with pytest.raises(ValueError, match="type one of the target"):
        validate_netexec_request({**base, "confirmed": True}, TARGETS)
    with pytest.raises(ValueError, match="does not name one of the targets"):
        validate_netexec_request(
            {**base, "confirmed": True,
             "confirm_target": "192.168.1.99"}, TARGETS)
    out = validate_netexec_request(
        {**base, "confirmed": True, "confirm_target": TARGETS[0]},
        TARGETS)
    assert out["confirmed"] is True


def test_confirm_target_inside_cidr_matches():
    out = validate_netexec_request(
        {"presets": ["P5"], "tier": "prove", "username": "alice",
         "confirmed": True, "confirm_target": "192.168.1.10"},
        ["192.168.1.0/24"])
    assert out["confirm_target"] == "192.168.1.10"


def test_credential_presets_need_username():
    with pytest.raises(ValueError, match="need a login"):
        validate_netexec_request(
            {"presets": ["P3"], "tier": "prove", "confirmed": True,
             "confirm_target": TARGETS[0]}, TARGETS)


def test_p6_needs_user_list_and_spray_passwords():
    base = {"presets": ["P6"], "tier": "full", "confirmed": True,
            "confirm_target": TARGETS[0]}
    with pytest.raises(ValueError, match="list of accounts"):
        validate_netexec_request(
            {**base, "spray_passwords": ["Password1"]}, TARGETS)
    with pytest.raises(ValueError, match="at least one password"):
        validate_netexec_request(
            {**base, "user_list": ["alice"]}, TARGETS)
    out = validate_netexec_request(
        {**base, "user_list": ["alice", "bob"],
         "spray_passwords": ["Password1"]}, TARGETS)
    assert out["user_list"] == ["alice", "bob"]
    assert out["spray_passwords"] == ["Password1"]


def test_unknown_preset_protocol_module_refused():
    with pytest.raises(ValueError, match="unknown NetExec preset"):
        validate_netexec_request(
            {"presets": ["P99"], "tier": "check"}, TARGETS)
    with pytest.raises(ValueError, match="unknown NetExec protocol"):
        validate_netexec_request(
            {"presets": ["P1"], "tier": "check",
             "advanced": {"protocol": "wmi"}}, TARGETS)
    with pytest.raises(ValueError, match="unknown NetExec module"):
        validate_netexec_request(
            {"presets": ["P1"], "tier": "check",
             "advanced": {"module": "enum_av"}}, TARGETS)
    # Allowed modules may be named (they run only via presets).
    validate_netexec_request(
        {"presets": ["P8"], "tier": "check",
         "advanced": {"modules": list(ALLOWED_MODULES)}}, TARGETS)


@pytest.mark.parametrize("flag", [
    "--sam", "--lsa", "--ntds", "--kerberos-keys", "--dpapi",
    "-x", "-X", "--exec-method", "--taskkill", "--put-file",
    "--mkfile", "--gen-relay-list", "-H", "--hash",
])
def test_forbidden_flags_refused_anywhere(flag):
    for options in (
        {"presets": ["P1"], "tier": "check",
         "advanced": {"extra_args": [flag]}},
        {"presets": ["P1"], "tier": "check",
         "advanced": {flag: True}},
        {"presets": ["P1"], "tier": "check",
         "advanced": {"note": flag}},
    ):
        with pytest.raises(ValueError, match="forbidden"):
            validate_netexec_request(options, TARGETS)


@pytest.mark.parametrize("module", [
    "lsassy", "nanodump", "backup_operator", "gpp_password",
    "gpp_autologin", "coerce_plus", "petitpotam", "printerbug",
    "dfscoerce", "shadowcoerce", "efsr_spray", "spooler-trigger",
    "pre2k", "ldap-checker",
])
def test_forbidden_modules_refused_anywhere(module):
    with pytest.raises(ValueError, match="forbidden"):
        validate_netexec_request(
            {"presets": ["P1"], "tier": "check",
             "advanced": {"module": module}}, TARGETS)
    with pytest.raises(ValueError, match="forbidden"):
        validate_netexec_request(
            {"presets": ["P1"], "tier": "check",
             "advanced": {"extra_args": ["-M", module]}}, TARGETS)


def test_forbidden_tuples_cover_brief_list():
    for flag in ("--sam", "--lsa", "--ntds", "--kerberos-keys",
                 "--dpapi", "-x", "-X", "--exec-method", "--taskkill",
                 "--put-file", "--mkfile", "--gen-relay-list", "-H",
                 "--hash"):
        assert flag in FORBIDDEN_FLAGS
    for module in ("lsassy", "nanodump", "backup_operator",
                   "gpp_password", "gpp_autologin", "coerce_plus",
                   "petitpotam", "printerbug", "dfscoerce",
                   "shadowcoerce", "efsr_spray", "spooler-trigger"):
        assert module in FORBIDDEN_MODULES


def test_spray_limits_and_jitter_validated():
    base = {"presets": ["P6"], "tier": "full", "confirmed": True,
            "confirm_target": TARGETS[0], "user_list": ["alice"],
            "spray_passwords": ["Password1"]}
    out = validate_netexec_request(
        {**base, "gfail_limit": 5, "jitter": "5-10"}, TARGETS)
    assert out["gfail_limit"] == 5 and out["jitter"] == "5-10"
    with pytest.raises(ValueError, match="gfail_limit"):
        validate_netexec_request({**base, "gfail_limit": 0}, TARGETS)
    with pytest.raises(ValueError, match="jitter"):
        validate_netexec_request({**base, "jitter": "soon"}, TARGETS)


def test_local_auth_and_domain_are_exclusive():
    with pytest.raises(ValueError, match="either a domain account"):
        validate_netexec_request(
            {"presets": ["P5"], "tier": "prove", "username": "alice",
             "domain": "CORP", "local_auth": True, "confirmed": True,
             "confirm_target": TARGETS[0]}, TARGETS)


def test_no_targets_or_presets_refused():
    with pytest.raises(ValueError, match="at least one computer"):
        validate_netexec_request({"presets": ["P1"]}, [])
    with pytest.raises(ValueError, match="at least one check"):
        validate_netexec_request({"presets": []}, TARGETS)


def test_private_targets_only():
    from scanner.netexec_policy import validate_netexec_targets
    validate_netexec_targets(["192.168.1.23", "10.1.2.0/24",
                              "100.95.21.58"])
    for bad in (["8.8.8.8"], ["127.0.0.1"], ["192.168.0.0/15"],
                ["169.254.1.1"]):
        try:
            validate_netexec_targets(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{bad} allowed")
    validate_netexec_targets(["host.lan"],
                             resolver=lambda h: ["192.168.1.5"])
    try:
        validate_netexec_targets(["host.example"],
                                 resolver=lambda h: ["93.184.216.34"])
    except ValueError:
        pass
    else:
        raise AssertionError("public hostname allowed")
