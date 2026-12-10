"""Check Point collector (1.31.0, brief section 3.6).

Management API against the MANAGEMENT server (not the gateway):
POST /web_api/login -> sid, sent back as the X-chkp-sid header.
All collection calls are show-* queries (reads carried by POST).
The single exception is POST /web_api/logout in a finally block:
session cleanup only, it changes no configuration, and it is
best-effort so a dead session never masks the collected data.

Rule numbers are not returned by the API: position is the index
in the flattened rulebase list, recorded as such, never invented.
Inline layers are queried separately and flattened in order with
the layer name recorded on every rule. Secrets and the session
id are never returned or logged. collect() never raises.
"""
from __future__ import annotations

try:
    from ._common import (base_url_for, empty_result, http_client,
                          join_values, make_nat, make_object, make_rule,
                          safe_error, to_int, truthy)
except ImportError:  # pragma: no cover - direct module load
    from _common import (base_url_for, empty_result, http_client,
                         join_values, make_nat, make_object, make_rule,
                         safe_error, to_int, truthy)

VENDOR = "checkpoint"

FORBIDDEN_API_COMMANDS = (
    "add-access-rule", "set-access-rule", "delete-access-rule",
    "add-nat-rule", "set-nat-rule", "delete-nat-rule",
    "add-host", "set-host", "delete-host",
    "add-network", "set-network", "delete-network",
    "add-group", "set-group", "delete-group",
    "add-service-tcp", "add-service-udp",
    "add-object", "set-object", "delete-object",
    "publish", "discard", "install-policy", "install-license",
    "run-script", "set-session",
)

# mgmt_cli show-* subcommands (read-only queries).
SSH_ALLOW_LIST = (
    "show-access-layers",
    "show-access-rulebase",
    "show-nat-rulebase",
    "show-hosts",
    "show-networks",
    "show-groups",
    "show-services-tcp",
    "show-services-udp",
)

_PAGE_LIMIT = 500
_MAX_PAGES = 200


def _cred_parts(cred: dict) -> tuple[str, str, dict]:
    ids = cred.get("identifiers") or {}
    username = str(cred.get("username") or ids.get("username") or "")
    secret = str(cred.get("secret") or cred.get("password") or "")
    return username, secret, ids


def _name_of(value, dictionary: dict) -> str:
    """UID / {name} / plain string -> display name via dictionary."""
    if value is None:
        return ""
    if isinstance(value, dict):
        if value.get("name"):
            return str(value["name"])
        uid = str(value.get("uid") or "")
        return dictionary.get(uid, uid)
    text = str(value)
    return dictionary.get(text, text)


def _names_of(value, dictionary: dict) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [n for n in (_name_of(v, dictionary) for v in items) if n]


def _dictionary_from(payload: dict, dictionary: dict) -> dict:
    for entry in (payload or {}).get("objects-dictionary") or []:
        if isinstance(entry, dict) and entry.get("uid") and entry.get("name"):
            dictionary[str(entry["uid"])] = str(entry["name"])
    return dictionary


def parse_access_rule(entry: dict, idx: int, layer: str,
                      dictionary: dict) -> dict:
    action = entry.get("action")
    action_name = action.get("name") if isinstance(action, dict) else action
    hits = entry.get("hits")
    hit_count = None
    last_hit = None
    if isinstance(hits, dict):
        hit_count = to_int(hits.get("value"))
        last_hit = hits.get("last-hit-time") or hits.get("last_hit_time")
        if isinstance(last_hit, dict):
            last_hit = last_hit.get("iso-8601") or last_hit.get("posix")
    elif hits is not None:
        hit_count = to_int(hits)
    track = entry.get("track")
    track_name = track.get("name") or track.get("type") if isinstance(track, dict) else track
    log = None
    if track_name:
        log = str(track_name).strip().lower() not in ("none", "no log", "")
    rule = make_rule(
        VENDOR, idx, ref=str(entry.get("uid") or ""),
        name=str(entry.get("name") or ""),
        source=_names_of(entry.get("source"), dictionary) or "any",
        destination=_names_of(entry.get("destination"), dictionary) or "any",
        service=_names_of(entry.get("service"), dictionary),
        action=str(action_name or "allow"),
        enabled=truthy(entry.get("enabled"), default=True),
        log=log, hit_count=hit_count,
        last_hit_at=str(last_hit) if last_hit else None,
        description=str(entry.get("comments") or entry.get("name") or ""))
    rule["layer"] = layer
    rule["position"] = idx
    return rule


def flatten_rulebase(entries: list, layer: str, dictionary: dict,
                     start_idx: int = 0) -> tuple[list[dict], list[str]]:
    """Flatten sections; return (rules, inline layer names in order).

    Inline-layer rules are NOT in this payload: the caller queries
    each named inline layer and splices its rules in. To keep the
    splice point, an inline rule keeps its own entry here and the
    caller inserts the inline rules straight after it.
    """
    rules: list[dict] = []
    inline_layers: list[str] = []

    def walk(items: list) -> None:
        for entry in items or []:
            if not isinstance(entry, dict):
                continue
            entry_type = str(entry.get("type") or "")
            if entry_type == "access-section" or (
                    "rulebase" in entry and entry_type != "access-rule"):
                walk(entry.get("rulebase") or [])
                continue
            rule = parse_access_rule(entry, start_idx + len(rules),
                                     layer, dictionary)
            inline = entry.get("inline-layer")
            inline_name = _name_of(inline, dictionary) if inline else ""
            if inline_name:
                rule["inline_layer"] = inline_name
                if inline_name not in inline_layers:
                    inline_layers.append(inline_name)
            rules.append(rule)

    walk(entries)
    return rules, inline_layers


def parse_nat_rulebase(entries: list, dictionary: dict,
                       start_idx: int = 0) -> list[dict]:
    nats: list[dict] = []

    def walk(items: list) -> None:
        for entry in items or []:
            if not isinstance(entry, dict):
                continue
            entry_type = str(entry.get("type") or "")
            if entry_type == "nat-section" or (
                    "rulebase" in entry and entry_type != "nat-rule"):
                walk(entry.get("rulebase") or [])
                continue
            orig_src = _names_of(entry.get("original-source"), dictionary)
            tran_src = _names_of(entry.get("translated-source"), dictionary)
            orig_dst = _names_of(entry.get("original-destination"), dictionary)
            tran_dst = _names_of(entry.get("translated-destination"), dictionary)
            method = str(entry.get("method") or "").lower()
            if "static" in method:
                kind = "static"
            elif tran_dst and tran_dst != orig_dst:
                kind = "dnat"
            else:
                kind = "snat"
            translated = tran_dst if kind == "dnat" else tran_src
            if kind == "static":
                translated = tran_src or tran_dst
            nat = make_nat(
                VENDOR, start_idx + len(nats),
                ref=str(entry.get("uid") or ""), kind=kind,
                source=orig_src or "any", destination=orig_dst,
                translated=translated,
                port=_names_of(entry.get("translated-service")
                               or entry.get("original-service"), dictionary),
                enabled=truthy(entry.get("enabled"), default=True))
            nat["name"] = str(entry.get("name") or "")
            nat["position"] = start_idx + len(nats)
            nats.append(nat)

    walk(entries)
    return nats


def parse_objects(payloads: dict, dictionary: dict) -> list[dict]:
    """payloads: kind -> list of API object dicts."""
    objects: list[dict] = []
    for kind, entries in (payloads or {}).items():
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "")
            if not name:
                continue
            value = ""
            members: list[str] = []
            if kind == "host":
                value = str(entry.get("ipv4-address")
                            or entry.get("ipv6-address") or "")
                members = [value] if value else []
            elif kind == "network":
                subnet = str(entry.get("subnet4") or entry.get("subnet6") or "")
                mask = entry.get("mask-length4") or entry.get("mask-length6")
                value = f"{subnet}/{mask}" if subnet and mask is not None else subnet
                members = [value] if value else []
            elif kind == "group":
                members = _names_of(entry.get("members"), dictionary)
            elif kind in ("service-tcp", "service-udp"):
                port = entry.get("port")
                proto = "tcp" if kind.endswith("tcp") else "udp"
                value = f"{proto}/{port}" if port is not None else proto
                members = [value]
            else:
                value = join_values(entry.get("ipv4-address")
                                    or entry.get("subnet4") or "")
                members = [value] if value else []
            objects.append(make_object(kind, name, members=members,
                                       value=value))
    return objects


def _post(client, path: str, payload: dict, headers: dict):
    """(json_or_None, error_note_or_None); never echoes the body."""
    try:
        resp = client.post(path, json=payload, headers=headers)
    except Exception as exc:  # noqa: BLE001 - never raise
        return None, safe_error(exc, f"Check Point {path} failed: ")
    if resp.status_code in (401, 403):
        return None, (f"Check Point {path} authentication failed "
                      f"(HTTP {resp.status_code})")
    if resp.status_code != 200:
        return None, f"Check Point {path} failed (HTTP {resp.status_code})"
    try:
        data = resp.json()
    except Exception:
        return None, f"Check Point {path} returned non-JSON data"
    return data if isinstance(data, dict) else {}, None


def _post_paginated(client, path: str, payload: dict, headers: dict,
                    list_key: str, dictionary: dict,
                    notes: list) -> list:
    """Offset/limit pagination driven by the API total field."""
    collected: list = []
    offset = 0
    for _page in range(_MAX_PAGES):
        page_payload = dict(payload)
        page_payload["offset"] = offset
        page_payload["limit"] = _PAGE_LIMIT
        data, err = _post(client, path, page_payload, headers)
        if err:
            notes.append(err)
            break
        _dictionary_from(data, dictionary)
        batch = data.get(list_key) or []
        if not isinstance(batch, list):
            break
        collected.extend(batch)
        total = to_int(data.get("total"))
        offset += len(batch)
        if not batch or total is None or offset >= total:
            break
    return collected


def collect(cred: dict, host: str, timeout: int = 10, transport=None,
            ssh_runner=None) -> dict:
    result = empty_result()
    cred = cred or {}
    username, secret, ids = _cred_parts(cred)
    base = base_url_for(cred, host)
    dictionary: dict[str, str] = {}
    sid = ""
    client = None
    try:
        client = http_client(base, timeout=timeout, transport=transport,
                             headers={"Content-Type": "application/json"})
        login_payload: dict = {"user": username, "password": secret}
        domain = str(ids.get("domain") or cred.get("domain") or "").strip()
        if domain:
            login_payload["domain"] = domain
        login, err = _post(client, "/web_api/login", login_payload, {})
        if err:
            result["notes"].append(err)
            return result
        sid = str((login or {}).get("sid") or "")
        if not sid:
            result["notes"].append(
                "Check Point login succeeded but returned no session id")
            return result
        result["authenticated"] = True
        result["evidence"] = "Check Point Management API login succeeded"
        headers = {"X-chkp-sid": sid}

        # Which layers to read.
        layer_names: list[str] = []
        wanted_layer = str(ids.get("layer") or cred.get("layer") or "").strip()
        package = str(ids.get("package") or cred.get("package") or "").strip()
        if wanted_layer:
            layer_names = [wanted_layer]
        elif package:
            data, err = _post(client, "/web_api/show-package",
                              {"name": package}, headers)
            if err:
                result["notes"].append(err)
            else:
                _dictionary_from(data, dictionary)
                for layer in (data or {}).get("access-layers") or []:
                    name = _name_of(layer, dictionary)
                    if name:
                        layer_names.append(name)
            if not layer_names:
                layer_names = [package]
        else:
            layers = _post_paginated(
                client, "/web_api/show-access-layers",
                {"details-level": "standard"}, headers, "objects",
                dictionary, result["notes"])
            for layer in layers:
                if isinstance(layer, dict) and layer.get("name"):
                    layer_names.append(str(layer["name"]))
            if not layer_names:
                result["notes"].append(
                    "Check Point returned no access layers")

        # Access rulebases, flattening sections and inline layers.
        visited_layers: set[str] = set()

        def read_layer(layer_name: str) -> list[dict]:
            if layer_name in visited_layers:
                return []
            visited_layers.add(layer_name)
            entries = _post_paginated(
                client, "/web_api/show-access-rulebase",
                {"name": layer_name, "details-level": "standard",
                 "use-object-dictionary": True, "show-hits": True},
                headers, "rulebase", dictionary, result["notes"])
            rules, _inline = flatten_rulebase(entries, layer_name,
                                              dictionary)
            expanded: list[dict] = []
            for rule in rules:
                expanded.append(rule)
                inline_name = rule.get("inline_layer")
                if inline_name:
                    expanded.extend(read_layer(inline_name))
            return expanded

        all_rules: list[dict] = []
        for layer_name in layer_names:
            all_rules.extend(read_layer(layer_name))
        for idx, rule in enumerate(all_rules):
            rule["order_index"] = idx
            rule["position"] = idx
        result["rules"] = all_rules

        nat_entries = _post_paginated(
            client, "/web_api/show-nat-rulebase",
            {"details-level": "standard", "use-object-dictionary": True},
            headers, "rulebase", dictionary, result["notes"])
        result["nats"] = parse_nat_rulebase(nat_entries, dictionary)

        object_payloads: dict[str, list] = {}
        for kind, path in (("host", "/web_api/show-hosts"),
                           ("network", "/web_api/show-networks"),
                           ("group", "/web_api/show-groups"),
                           ("service-tcp", "/web_api/show-services-tcp"),
                           ("service-udp", "/web_api/show-services-udp")):
            object_payloads[kind] = _post_paginated(
                client, path, {"details-level": "standard"},
                headers, "objects", dictionary, result["notes"])
        result["objects"] = parse_objects(object_payloads, dictionary)
        return result
    except Exception as exc:  # noqa: BLE001 - never raise
        result["notes"].append(safe_error(exc, "Check Point failed: "))
        return result
    finally:
        if client is not None and sid:
            # Session cleanup only (see module docstring).
            try:
                client.post("/web_api/logout", json={},
                            headers={"X-chkp-sid": sid})
            except Exception:
                pass
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
