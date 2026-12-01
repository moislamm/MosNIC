"""1.10.1 engine reporting: engine scope columns on reports and
scheduled_reports.

Revision ID: 0028
Revises: 0027 (single head)

What it adds:
1. `reports.engine` (String(50), nullable) + `reports.engine_run_id`
   (UUID, nullable) — which engine run a report covers, when it is
   an engine report.
2. The same two columns on `scheduled_reports`, so a scheduled
   report can cover one engine run and every run of the schedule
   generates the same engine content.

Deliberately NO foreign key on engine_run_id: the id lives in one
of eight different tables (seven engine run tables + scans for
masscan/zmap), so no single FK can point at it. Existence is
validated at creation time (reports API + scheduled-reports API)
and re-checked at generation time (services/reports.
resolve_engine_run raises when the run is gone — generation then
fails honestly instead of rendering another run's data).

Data moves: none (new nullable columns only).
"""
revision = "0028"
down_revision = "0027"

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.add_column("reports", sa.Column("engine", sa.String(50), nullable=True))
    op.add_column("reports", sa.Column("engine_run_id", sa.Uuid(), nullable=True))
    op.add_column("scheduled_reports", sa.Column("engine", sa.String(50), nullable=True))
    op.add_column("scheduled_reports", sa.Column("engine_run_id", sa.Uuid(), nullable=True))


def downgrade():
    op.drop_column("scheduled_reports", "engine_run_id")
    op.drop_column("scheduled_reports", "engine")
    op.drop_column("reports", "engine_run_id")
    op.drop_column("reports", "engine")
