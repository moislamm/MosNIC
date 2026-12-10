"""1.30.11 Master Scan (brief §1.1/§7.2/§8.1/§9).

Revision ID: 0048
Revises: 0047 (single head)

What it adds:
1. `master_runs` + `master_stages` tables (brief §1.1) — plain
   VARCHAR/JSON/Boolean/DateTime only, NEVER a Postgres ENUM (the
   0002 trap). master_stages.master_run_id is a real FK with
   ON DELETE CASCADE; the stage's run_id/scan_id carry NO FK (the
   id lives in one of many run tables — the 0028 polymorphic
   pattern). master_runs.locked_until is the poller's 120 s guard
   (§1.2).
2. `reports.master_run_id` + `scheduled_reports.master_run_id`
   (UUID NULL, no FK — the 0028 pattern).
3. `vulnerability_findings.engine_run_id` (UUID NULL, no FK — the
   same pattern). CORRECTION (tree survey 2026-12-06): the brief's
   Rev. 2 claim that this column "already exists" was WRONG —
   models.py:523 is Report.engine_run_id and :774 is
   ScheduledReport's; VulnerabilityFinding never had one, and
   migration 0028 never added it (the 0038 docstring claiming
   otherwise is also wrong). 0048 adds it.
4. RBAC backfill for the 7 `masterscan.*` keys (the 0027/0047
   pattern — append to already-seeded built-in roles, never
   overwrite custom roles, idempotent): junior gains view only;
   senior/manager/superadmin gain all 7. That takes RBAC to
   219 grantable / 219 catalogued (213/212 before: masterscan.view
   was catalogued but ungranted).

Downgrade: drops the two tables, drops the three columns, and
strips the 7 masterscan.* keys from every role (the 0027 pattern).
"""
revision = "0048"
down_revision = "0047"

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

MASTERSCAN_KEYS = ("masterscan.view", "masterscan.run", "masterscan.cancel",
                   "masterscan.restart", "masterscan.export",
                   "masterscan.archive", "masterscan.delete")


def _new_keys_for_role(role_name: str) -> list[str]:
    if role_name == "junior":
        return ["masterscan.view"]
    if role_name in ("senior", "manager", "superadmin"):
        return list(MASTERSCAN_KEYS)
    return []


def upgrade():
    op.create_table(
        "master_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=True),
        sa.Column("targets", sa.JSON(), nullable=False),
        sa.Column("expanded_targets", sa.JSON(), nullable=True),
        sa.Column("mode", sa.String(20), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("stage", sa.String(100), nullable=True),
        sa.Column("progress_note", sa.Text(), nullable=True),
        sa.Column("plan", sa.JSON(), nullable=False),
        sa.Column("options", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("has_failures", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("warnings", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("celery_task_id", sa.String(255), nullable=True),
        sa.Column("locked_until", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("elapsed_seconds", sa.Float(), nullable=True),
        sa.Column("archived", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("archived_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_master_runs_status", "master_runs", ["status"])
    op.create_index("ix_master_runs_created_at", "master_runs", ["created_at"])
    op.create_table(
        "master_stages",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("master_run_id", sa.Uuid(),
                  sa.ForeignKey("master_runs.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("engine", sa.String(50), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=True),
        sa.Column("scan_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("stage", sa.String(100), nullable=True),
        sa.Column("targets", sa.JSON(), nullable=True),
        sa.Column("trigger", sa.String(100), nullable=True),
        sa.Column("trigger_detail", sa.JSON(), nullable=True),
        sa.Column("depends_on_seq", sa.Integer(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("result_counts", sa.JSON(), nullable=True),
        sa.Column("celery_task_id", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("ended_at", sa.DateTime(), nullable=True),
        sa.Column("elapsed_seconds", sa.Float(), nullable=True),
    )
    op.create_index("ix_master_stages_master_run_id", "master_stages",
                    ["master_run_id"])
    op.create_index("ix_master_stages_status", "master_stages", ["status"])
    op.add_column("reports",
                  sa.Column("master_run_id", sa.Uuid(), nullable=True))
    op.add_column("scheduled_reports",
                  sa.Column("master_run_id", sa.Uuid(), nullable=True))
    op.add_column("vulnerability_findings",
                  sa.Column("engine_run_id", sa.Uuid(), nullable=True))
    # RBAC backfill for already-seeded built-in roles (0027/0047
    # pattern — merge only missing keys; custom roles untouched).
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
    # Strip the masterscan.* keys from every role (0027 pattern).
    bind = op.get_bind()
    all_new = set(MASTERSCAN_KEYS)
    rows = list(bind.execute(text("SELECT id, permissions FROM roles")))
    for row_id, permissions in rows:
        try:
            perms = json.loads(permissions) if isinstance(permissions, str) else list(permissions or [])
        except (ValueError, TypeError):
            continue
        stripped = [p for p in perms if p not in all_new]
        if stripped != list(perms):
            bind.execute(
                text("UPDATE roles SET permissions = :perms WHERE id = :id"),
                {"perms": json.dumps(stripped), "id": str(row_id)},
            )
    op.drop_column("vulnerability_findings", "engine_run_id")
    op.drop_column("scheduled_reports", "master_run_id")
    op.drop_column("reports", "master_run_id")
    op.drop_index("ix_master_stages_status", table_name="master_stages")
    op.drop_index("ix_master_stages_master_run_id", table_name="master_stages")
    op.drop_table("master_stages")
    op.drop_index("ix_master_runs_created_at", table_name="master_runs")
    op.drop_index("ix_master_runs_status", table_name="master_runs")
    op.drop_table("master_runs")
