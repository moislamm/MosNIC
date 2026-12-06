"""1.29.0 Config drift — core platform (brief §5, Rev. 4 point 2).

Revision ID: 0041
Revises: 0040 (single head — verified free at build time; 0039 is
taken by the 1.28.0 SSH collector, 0040 by the patch view)

What it adds:
1. `device_configs` — one row per collection per device (the history;
   nothing is overwritten). raw_config / clean_config / diff_text are
   Fernet-encrypted by the service layer, never stored plain (§6.5).
   device_id FK ON DELETE CASCADE (a config with no device is
   meaningless, unlike a finding). normaliser_version is the
   strip-list version (§6.1) — extra beyond the brief's column list,
   required by the brief's own versioning rule.
2. `config_baselines` — one row per device per baseline type
   (golden | last_known_good), unique (device_id, baseline_type).
3. `config_drift_findings` — one row per drift event. device_id FK
   ON DELETE SET NULL (a finding is evidence, kept even if the
   device is removed — the VulnerabilityFinding precedent). created_by
   is extra beyond the brief's column list: 1.21.0 owner-scoping
   needs it (nightly NULL = superadmin-only, Mo's Q11 answer).
4. `config_credentials` — §5.4 Option A (preferred): dedicated
   config-credential rows, separate from the ssh_password vault rows
   (Mo's Q14 answer). Fernet-encrypted secret, fingerprint only.
5. `config_drift_runs` — one row per collection run; the
   already-running guard (§4.2, ARP-sync pattern) needs a DB row
   because the beat task and the API run in different processes.
6. `config_drift_assignments` — per-device collector assignment
   (Q13, decided 2026-12-04 ~20:05: Mo picks the collector kind per
   box in Settings; no auto-assign; a box with no pick gets no
   collector). No Device column was added (task forbids Device
   changes).
7. RBAC backfill (the 0027/0031/0034/0036/0040 pattern): the 7
   per-engine keys + config.approve (201 -> 209). Junior gains
   config_drift.view; senior gains view + run/cancel/import/export/
   archive; manager gains those + config.approve; superadmin gains
   all 8. config_drift.delete stays superadmin-only (the 0038 precedent).
   Custom roles are untouched.

Data moves: none (new tables only; the role backfill only appends
keys that did not exist before).

Downgrade: drops the six tables and strips the eight config drift keys
(config_drift.* x 7 + config.approve) from every role. It touches
nothing else — never devices, vulnerability_findings, or any other
feature's tables.
"""
revision = "0041"
down_revision = "0040"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

ALL_NEW_KEYS = [
    "config_drift.view", "config_drift.run", "config_drift.cancel", "config_drift.import",
    "config_drift.export", "config_drift.archive", "config_drift.delete",
    "config.approve",
]


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name == "junior":
        return ["config_drift.view"]
    if role_name == "senior":
        return ["config_drift.view", "config_drift.run", "config_drift.cancel",
                "config_drift.import", "config_drift.export", "config_drift.archive"]
    if role_name in ("manager",):
        return ["config_drift.view", "config_drift.run", "config_drift.cancel",
                "config_drift.import", "config_drift.export",
                "config_drift.archive", "config.approve"]
    if role_name == "superadmin":
        return list(ALL_NEW_KEYS)
    return []


def upgrade():
    # 1.29.1: every create_table / create_index carries if_not_exists=True
    # (Alembic 1.14's name for the tolerance; the old checkfirst kwarg
    # is rejected by this Alembic — it is passed through to Table and
    # raises TypeError — so if_not_exists is the correct spelling here;
    # it renders CREATE TABLE / INDEX IF NOT EXISTS on Postgres).
    # The 1.29.0 retry failed at migrate because the six tables (and
    # four of the nine indexes — ix_config_drift_findings_severity,
    # ix_config_drift_findings_created_at, ix_config_credentials_name,
    # ix_config_drift_runs_status, which create_all auto-creates from
    # the models' index=True columns under the same names) already
    # existed: the running 1.29.0 code's startup create_all created
    # them after the attempt-2 rollback, and the rollback's downgrade
    # drops them only for create_all to recreate them on restart — so
    # the trap persists for ANY same-version retry. if_not_exists makes
    # the migration tolerate the pre-existing (empty) tables and
    # indexes; the RBAC backfill below is already idempotent (merge
    # only missing keys). The create_all schema and this migration's
    # column definitions are the same models — proven by
    # tests/test_config_drift_migration_1_29_1.py, which applies 0041
    # over create_all-seeded tables and exercises the ORM models
    # afterwards (known harmless deltas, same either way: create_all
    # tables lack the
    # server_defaults and the single-column auto-indexes the migration
    # does not name; the migration tables lack the single-column
    # auto-indexes create_all adds — indexes only, no behaviour).
    op.create_table(
        "device_configs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("collector_family", sa.String(50), nullable=False),
        sa.Column("collected_at", sa.DateTime(), nullable=False),
        sa.Column("raw_config", sa.Text(), nullable=True),
        sa.Column("clean_config", sa.Text(), nullable=True),
        sa.Column("config_hash", sa.String(64), nullable=True),
        sa.Column("normaliser_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("collection_status", sa.String(20), nullable=False, server_default="ok"),
        sa.Column("collection_error", sa.Text(), nullable=True),
        sa.Column("source_scope", sa.String(255), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        if_not_exists=True
    )
    op.create_index("ix_device_configs_device_collected", "device_configs",
                    ["device_id", "collected_at"], if_not_exists=True)
    op.create_index("ix_device_configs_hash", "device_configs", ["config_hash"], if_not_exists=True)
    op.create_table(
        "config_baselines",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("baseline_type", sa.String(20), nullable=False),
        sa.Column("baseline_hash", sa.String(64), nullable=False),
        sa.Column("baseline_config", sa.Text(), nullable=True),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(), nullable=False),
        sa.Column("golden_rule_set", sa.String(50), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"]),
        sa.UniqueConstraint("device_id", "baseline_type",
                            name="uq_config_baseline_device_type"),
        if_not_exists=True
    )
    op.create_index("ix_config_baselines_device_type", "config_baselines",
                    ["device_id", "baseline_type"], if_not_exists=True)
    op.create_table(
        "config_drift_findings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(), nullable=True),
        sa.Column("device_config_id", sa.Uuid(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("change_summary", sa.String(500), nullable=False),
        sa.Column("diff_text", sa.Text(), nullable=True),
        sa.Column("scored_parts", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("dismiss_reason", sa.Text(), nullable=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["device_config_id"], ["device_configs.id"]),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        if_not_exists=True
    )
    op.create_index("ix_config_drift_findings_device_status",
                    "config_drift_findings", ["device_id", "status"], if_not_exists=True)
    op.create_index("ix_config_drift_findings_severity",
                    "config_drift_findings", ["severity"], if_not_exists=True)
    op.create_index("ix_config_drift_findings_created_at",
                    "config_drift_findings", ["created_at"], if_not_exists=True)
    op.create_table(
        "config_credentials",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False, unique=True),
        sa.Column("kind", sa.String(50), nullable=False),
        sa.Column("family", sa.String(50), nullable=True),
        sa.Column("scope", sa.String(255), nullable=True),
        sa.Column("username", sa.String(255), nullable=True),
        sa.Column("secret_encrypted", sa.Text(), nullable=True),
        sa.Column("fingerprint", sa.String(12), nullable=True),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column("last_failed_at", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        if_not_exists=True
    )
    op.create_index("ix_config_credentials_name", "config_credentials", ["name"], if_not_exists=True)
    op.create_table(
        "config_drift_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="running"),
        sa.Column("triggered_by", sa.String(20), nullable=False),
        sa.Column("device_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("devices_checked", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("devices_drifted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("devices_failed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_created", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        if_not_exists=True
    )
    op.create_index("ix_config_drift_runs_status", "config_drift_runs", ["status"], if_not_exists=True)
    op.create_table(
        "config_drift_assignments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("collector_family", sa.String(50), nullable=False),
        sa.Column("method", sa.String(20), nullable=True),
        sa.Column("updated_by", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"]),
        if_not_exists=True
    )
    op.create_index("ix_config_drift_assignments_device",
                    "config_drift_assignments", ["device_id"], if_not_exists=True)
    # RBAC backfill (the 0027/0031/0034/0036/0040 pattern): append to
    # the already-seeded built-in roles, never overwrite custom roles.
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
    op.drop_table("config_drift_assignments", if_exists=True)
    op.drop_table("config_drift_runs", if_exists=True)
    op.drop_table("config_credentials", if_exists=True)
    op.drop_table("config_drift_findings", if_exists=True)
    op.drop_table("config_baselines", if_exists=True)
    op.drop_table("device_configs", if_exists=True)
