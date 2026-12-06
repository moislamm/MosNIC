"""1.27.0 Deep Discovery (Rev. 4): all §4 tables + RBAC backfill.

Revision ID: 0038
Revises: 0037 (single head — verified free at build time)

What it adds (mosnic-deep-discovery-brief.md §4, re-numbered at build
time — the brief's 0032/0031/1.13.0 are stale):
1. Run/result table pairs (the _make_engine_models shape, 0027/0034
   pattern) for the six new table engines: neighbours, wmi, sweep,
   zeroconf, banner, firewall. Flow is a listener (flow_sessions /
   flow_records), correlation is a service — neither gets run tables.
2. Hand-written tables: discovery_changes, device_interfaces,
   device_vlans, device_routes, device_wireless,
   device_field_provenance, correlation_conflicts, correlation_runs,
   firewall_rules, firewall_nat, firewall_objects, firewall_vpn,
   flow_sessions, flow_records, snmp_traps, discovery_schedules.
3. Extensions: devices.device_sources / last_discovery_at /
   correlation_status; device_neighbours.link_type / source / run_id
   (backfilled confirmed/snmp via server defaults);
   engine_credentials.scope / scope_ref (the vault is REUSED from
   1.14.0 — no second discovery_credentials table; see the build
   contract the design notes/deep-discovery-contract.md deviation 1).
4. vulnerability_findings.engine_run_id is NOT added here — it
   already exists (line 504 of models.py, the 0028 pattern).
5. RBAC backfill: 56 new keys (7 per slug x 7 slugs incl. flow, plus
   firewall.rules, correlation.view/review/merge/export,
   discovery.credentials, discovery.polling). Junior gets view keys;
   senior gets run/cancel/import/export/archive + firewall.rules +
   correlation.review/export + discovery.credentials; manager adds
   correlation.merge + discovery.polling; superadmin gets all.
   Delete is superadmin-only for discovery methods (brief §8.1 table
   — NOT the standard senior-delete engine tier). Custom roles untouched.

Downgrade: strips the 56 keys from every role, drops every 0038
table/column. The downgrade target is 0037.
"""
revision = "0038"
down_revision = "0037"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

# (slug, run_table, result_table) — the six new TABLE engines.
TABLE_ENGINES = (
    ("neighbours", "neighbour_runs", "neighbour_results"),
    ("wmi", "wmi_runs", "wmi_results"),
    ("sweep", "sweep_runs", "sweep_results"),
    ("zeroconf", "zeroconf_runs", "zeroconf_results"),
    ("banner", "banner_runs", "banner_results"),
    ("firewall", "firewall_runs", "firewall_results"),
)

ACTIONS = ("view", "run", "cancel", "import", "export", "archive", "delete")

# Slugs that get the standard 7 keys (incl. flow, a listener with no
# run tables — its keys still gate its session endpoints).
KEY_SLUGS = ("neighbours", "wmi", "sweep", "zeroconf", "banner", "firewall", "flow")

ALL_NEW_KEYS = (
    [f"{slug}.{a}" for slug in KEY_SLUGS for a in ACTIONS]
    + ["firewall.rules"]
    + ["correlation.view", "correlation.review", "correlation.merge",
       "correlation.export"]
    + ["discovery.credentials", "discovery.polling"]
)


def _new_keys_for_role(name: str) -> list[str]:
    if name == "junior":
        return [f"{slug}.view" for slug in KEY_SLUGS] + ["correlation.view"]
    if name == "senior":
        keys = []
        for slug in KEY_SLUGS:
            keys += [f"{slug}.{a}" for a in
                     ("run", "cancel", "import", "export", "archive")]
        keys += ["firewall.rules", "correlation.review",
                 "correlation.export", "discovery.credentials"]
        return keys
    if name == "manager":
        return ["correlation.merge", "discovery.polling"]
    if name == "superadmin":
        return list(ALL_NEW_KEYS)
    return []


def _create_run_result_tables():
    for _slug, run_table, result_table in TABLE_ENGINES:
        op.create_table(
            run_table,
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("target", sa.Text(), nullable=False),
            sa.Column("options", sa.JSON(), nullable=False,
                      server_default="{}"),
            sa.Column("status", sa.String(20), nullable=False,
                      server_default="pending"),
            sa.Column("stage", sa.String(100), nullable=True),
            sa.Column("progress_note", sa.Text(), nullable=True),
            sa.Column("celery_task_id", sa.String(255), nullable=True),
            sa.Column("raw_output_path", sa.String(500), nullable=True),
            sa.Column("error", sa.Text(), nullable=True),
            sa.Column("emails_found", sa.Integer(), nullable=False,
                      server_default="0"),
            sa.Column("hosts_found", sa.Integer(), nullable=False,
                      server_default="0"),
            sa.Column("ips_found", sa.Integer(), nullable=False,
                      server_default="0"),
            sa.Column("results_count", sa.Integer(), nullable=False,
                      server_default="0"),
            sa.Column("created_by", sa.Uuid(), nullable=True),
            sa.Column("started_at", sa.DateTime(), nullable=True),
            sa.Column("ended_at", sa.DateTime(), nullable=True),
            sa.Column("elapsed_seconds", sa.Float(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("archived", sa.Boolean(), nullable=False,
                      server_default=sa.false()),
            sa.Column("archived_at", sa.DateTime(), nullable=True),
        )
        op.create_index(f"ix_{run_table}_status", run_table, ["status"])
        op.create_index(f"ix_{run_table}_created_at", run_table,
                        ["created_at"])
        op.create_table(
            result_table,
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("run_id", sa.Uuid(),
                      sa.ForeignKey(f"{run_table}.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("kind", sa.String(20), nullable=False),
            sa.Column("value", sa.String(500), nullable=False),
            sa.Column("source", sa.String(100), nullable=True),
            sa.Column("extra", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("run_id", "kind", "value", "source",
                                name=f"uq_{result_table}_run_kind_value_source"),
        )
        op.create_index(f"ix_{result_table}_run_id", result_table, ["run_id"])
        op.create_index(f"ix_{result_table}_kind", result_table, ["kind"])
        op.create_index(f"ix_{result_table}_value", result_table, ["value"])
        op.create_index(f"ix_{result_table}_source", result_table, ["source"])


def upgrade():
    _create_run_result_tables()

    # --- Hand-written tables (§4.2) ---
    op.create_table(
        "device_interfaces",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("if_index", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(100), nullable=True),
        sa.Column("description", sa.String(500), nullable=True),
        sa.Column("mac_address", sa.String(17), nullable=True),
        sa.Column("ip_addresses", sa.JSON(), nullable=True),
        sa.Column("speed", sa.BigInteger(), nullable=True),
        sa.Column("duplex", sa.String(20), nullable=True),
        sa.Column("mtu", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(20), nullable=True),
        sa.Column("vlan_id", sa.Integer(), nullable=True),
        sa.Column("poe_status", sa.String(20), nullable=True),
        sa.Column("poe_watts", sa.Float(), nullable=True),
        sa.Column("in_octets", sa.BigInteger(), nullable=True),
        sa.Column("out_octets", sa.BigInteger(), nullable=True),
        sa.Column("in_errors", sa.BigInteger(), nullable=True),
        sa.Column("out_errors", sa.BigInteger(), nullable=True),
        sa.Column("last_polled_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_device_interfaces_device_id", "device_interfaces",
                    ["device_id"])
    op.create_table(
        "device_vlans",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("vlan_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(100), nullable=True),
        sa.Column("ports", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(20), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_device_vlans_device_id", "device_vlans", ["device_id"])
    op.create_table(
        "device_routes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        # Netmask stored AS REPORTED by the device (dotted quad +
        # prefix) — never forced to /24 (the another service bug, §15.1).
        sa.Column("destination", sa.String(45), nullable=False),
        sa.Column("netmask", sa.String(45), nullable=True),
        sa.Column("gateway", sa.String(45), nullable=True),
        sa.Column("interface", sa.String(100), nullable=True),
        sa.Column("protocol", sa.String(20), nullable=True),
        sa.Column("metric", sa.Integer(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_device_routes_device_id", "device_routes", ["device_id"])
    op.create_table(
        "device_wireless",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("ssid", sa.String(100), nullable=True),
        sa.Column("bssid", sa.String(17), nullable=True),
        sa.Column("channel", sa.Integer(), nullable=True),
        sa.Column("clients", sa.Integer(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_device_wireless_device_id", "device_wireless",
                    ["device_id"])
    op.create_table(
        "discovery_changes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("change_type", sa.String(50), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("old_value", sa.Text(), nullable=True),
        sa.Column("new_value", sa.Text(), nullable=True),
        sa.Column("run_id", sa.Uuid(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("acknowledged", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_discovery_changes_device_id", "discovery_changes",
                    ["device_id"])
    op.create_index("ix_discovery_changes_created_at", "discovery_changes",
                    ["created_at"])
    op.create_table(
        "device_field_provenance",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("field", sa.String(50), nullable=False),
        sa.Column("value", sa.Text(), nullable=True),
        sa.Column("source_engine", sa.String(50), nullable=False),
        sa.Column("source_run_id", sa.Uuid(), nullable=True),
        sa.Column("confidence", sa.String(20), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_device_field_provenance_device_id",
                    "device_field_provenance", ["device_id"])
    op.create_table(
        "correlation_conflicts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("conflict_type", sa.String(50), nullable=False),
        sa.Column("field", sa.String(50), nullable=True),
        sa.Column("values", sa.JSON(), nullable=True),
        sa.Column("sources", sa.JSON(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="open"),
        sa.Column("resolution", sa.JSON(), nullable=True),
        sa.Column("resolved_by", sa.Uuid(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("correlation_run_id", sa.Uuid(), nullable=True),
    )
    op.create_index("ix_correlation_conflicts_device_id",
                    "correlation_conflicts", ["device_id"])
    op.create_index("ix_correlation_conflicts_status",
                    "correlation_conflicts", ["status"])
    op.create_table(
        "correlation_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("trigger", sa.String(30), nullable=False),
        sa.Column("devices_checked", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("fields_merged", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("devices_merged", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("conflicts_opened", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("conflicts_resolved_auto", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="running"),
        sa.Column("notes", sa.Text(), nullable=True),
    )
    op.create_table(
        "firewall_rules",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("rule_uuid", sa.String(100), nullable=True),
        sa.Column("order_index", sa.Integer(), nullable=True),
        sa.Column("source", sa.String(255), nullable=True),
        sa.Column("destination", sa.String(255), nullable=True),
        sa.Column("service", sa.String(100), nullable=True),
        sa.Column("port", sa.String(100), nullable=True),
        sa.Column("protocol", sa.String(20), nullable=True),
        sa.Column("action", sa.String(20), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=True),
        sa.Column("log", sa.Boolean(), nullable=True),
        sa.Column("hit_count", sa.Integer(), nullable=True),
        sa.Column("last_hit_at", sa.DateTime(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("vendor", sa.String(50), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_firewall_rules_device_id", "firewall_rules",
                    ["device_id"])
    op.create_table(
        "firewall_nat",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("nat_id", sa.String(100), nullable=True),
        sa.Column("kind", sa.String(20), nullable=True),
        sa.Column("source", sa.String(255), nullable=True),
        sa.Column("destination", sa.String(255), nullable=True),
        sa.Column("translated", sa.String(255), nullable=True),
        sa.Column("port", sa.String(100), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_firewall_nat_device_id", "firewall_nat", ["device_id"])
    op.create_table(
        "firewall_objects",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("kind", sa.String(50), nullable=True),
        sa.Column("name", sa.String(255), nullable=True),
        sa.Column("members", sa.JSON(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_firewall_objects_device_id", "firewall_objects",
                    ["device_id"])
    op.create_table(
        "firewall_vpn",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(),
                  sa.ForeignKey("devices.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("tunnel_id", sa.String(100), nullable=True),
        sa.Column("kind", sa.String(20), nullable=True),
        sa.Column("peer", sa.String(255), nullable=True),
        sa.Column("status", sa.String(20), nullable=True),
        sa.Column("uptime_seconds", sa.BigInteger(), nullable=True),
        sa.Column("bytes_in", sa.BigInteger(), nullable=True),
        sa.Column("bytes_out", sa.BigInteger(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_firewall_vpn_device_id", "firewall_vpn", ["device_id"])
    op.create_table(
        "flow_sessions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("status", sa.String(20), nullable=False,
                  server_default="stopped"),
        sa.Column("ports", sa.JSON(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("stopped_at", sa.DateTime(), nullable=True),
        sa.Column("records_received", sa.Integer(), nullable=False,
                  server_default="0"),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "flow_records",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("dst_ip", sa.String(45), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.Integer(), nullable=True),
        sa.Column("bytes", sa.BigInteger(), nullable=True),
        sa.Column("packets", sa.BigInteger(), nullable=True),
        sa.Column("start_time", sa.DateTime(), nullable=True),
        sa.Column("end_time", sa.DateTime(), nullable=True),
        sa.Column("exporter_ip", sa.String(45), nullable=True),
        sa.Column("flow_version", sa.String(20), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_flow_records_src_ip", "flow_records", ["src_ip"])
    op.create_index("ix_flow_records_dst_ip", "flow_records", ["dst_ip"])
    op.create_index("ix_flow_records_created_at", "flow_records", ["created_at"])
    op.create_table(
        "snmp_traps",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_ip", sa.String(45), nullable=False),
        sa.Column("version", sa.String(10), nullable=True),
        sa.Column("trap_oid", sa.String(255), nullable=True),
        sa.Column("variables", sa.JSON(), nullable=True),
        sa.Column("received_at", sa.DateTime(), nullable=False),
        sa.Column("acknowledged", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
    )
    op.create_table(
        "discovery_schedules",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("method", sa.String(50), nullable=False),
        sa.Column("targets", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("options", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("interval_minutes", sa.Integer(), nullable=False,
                  server_default="60"),
        sa.Column("next_run_at", sa.DateTime(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False,
                  server_default=sa.true()),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    # --- Extensions to existing tables (§4.3) ---
    op.add_column("devices", sa.Column("device_sources", sa.JSON(),
                                       nullable=True))
    op.add_column("devices", sa.Column("last_discovery_at", sa.DateTime(),
                                       nullable=True))
    op.add_column("devices", sa.Column("correlation_status", sa.String(20),
                                       nullable=True))
    op.add_column("device_neighbours", sa.Column(
        "link_type", sa.String(20), nullable=False,
        server_default="confirmed"))
    op.add_column("device_neighbours", sa.Column(
        "source", sa.String(20), nullable=False, server_default="snmp"))
    op.add_column("device_neighbours", sa.Column("run_id", sa.Uuid(),
                                                 nullable=True))
    op.add_column("engine_credentials", sa.Column(
        "scope", sa.String(20), nullable=False, server_default="global"))
    op.add_column("engine_credentials", sa.Column("scope_ref", sa.Uuid(),
                                                  nullable=True))

    # --- RBAC backfill for already-seeded built-in roles (0034 pattern).
    # Custom roles are untouched.
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, name, permissions FROM roles")))
    for row_id, name, permissions in rows:
        if name not in ("junior", "senior", "manager", "superadmin"):
            continue
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            perms = []
        wanted = _new_keys_for_role(name)
        merged = list(dict.fromkeys(list(perms) + [k for k in wanted if k not in perms]))
        if merged != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(merged), "id": str(row_id)},
            )


def downgrade():
    # Strip the 1.27.0 keys from every role's permissions JSON.
    bind = op.get_bind()
    rows = list(bind.execute(text("SELECT id, permissions FROM roles")))
    for row_id, permissions in rows:
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            continue
        stripped = [p for p in perms if p not in ALL_NEW_KEYS]
        if stripped != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(stripped), "id": str(row_id)},
            )

    op.drop_column("engine_credentials", "scope_ref")
    op.drop_column("engine_credentials", "scope")
    op.drop_column("device_neighbours", "run_id")
    op.drop_column("device_neighbours", "source")
    op.drop_column("device_neighbours", "link_type")
    op.drop_column("devices", "correlation_status")
    op.drop_column("devices", "last_discovery_at")
    op.drop_column("devices", "device_sources")

    for table in ("discovery_schedules", "snmp_traps", "flow_records",
                  "flow_sessions", "firewall_vpn", "firewall_objects",
                  "firewall_nat", "firewall_rules", "correlation_runs",
                  "correlation_conflicts", "device_field_provenance",
                  "discovery_changes", "device_wireless", "device_routes",
                  "device_vlans", "device_interfaces"):
        op.drop_table(table)

    for _slug, run_table, result_table in reversed(TABLE_ENGINES):
        op.drop_index(f"ix_{result_table}_source", table_name=result_table)
        op.drop_index(f"ix_{result_table}_value", table_name=result_table)
        op.drop_index(f"ix_{result_table}_kind", table_name=result_table)
        op.drop_index(f"ix_{result_table}_run_id", table_name=result_table)
        op.drop_table(result_table)
        op.drop_index(f"ix_{run_table}_created_at", table_name=run_table)
        op.drop_index(f"ix_{run_table}_status", table_name=run_table)
        op.drop_table(run_table)
