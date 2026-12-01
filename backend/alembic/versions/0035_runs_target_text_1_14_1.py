"""1.14.1: widen engine run `target` from VARCHAR(500) to TEXT.

Revision ID: 0035
Revises: 0034 (Master Scan shifts to 0036 — its brief's claim on
0035 is superseded by queue order, this build lands first).

Why: the subfinder→massdns handoff joins every found subdomain into
one massdns target (~5,000 chars for example.com's 246 hosts) and
the direct massdns path takes up to 10,000 names — both blew past
the shared `_make_engine_models` VARCHAR(500) with
StringDataRightTruncation (500 on the handoff). All ten `*_runs`
tables share the column (models.py `_make_engine_models`), so all
ten are widened. VARCHAR(500) → TEXT is a safe widening, no data
moves.

Downgrade: narrows back to VARCHAR(500). It fails if any stored
target is longer than 500 chars — that is the honest price of the
downgrade; such rows only exist because of this fix.
"""
revision = "0035"
down_revision = "0034"

import sqlalchemy as sa
from alembic import op

# All ten table-engine run tables (models.py _make_engine_models).
RUN_TABLES = (
    "harvester_runs",
    "amass_runs",
    "whatweb_runs",
    "nikto_runs",
    "gobuster_runs",
    "ffuf_runs",
    "snmp_runs",
    "prowler_runs",
    "massdns_runs",
    "subfinder_runs",
)


def upgrade():
    for table in RUN_TABLES:
        # batch_alter_table: plain ALTER COLUMN is not supported on
        # SQLite, and the test below runs this migration on SQLite.
        # On Postgres batch mode issues the same ALTER COLUMN.
        with op.batch_alter_table(table) as batch_op:
            batch_op.alter_column("target", type_=sa.Text(),
                                  existing_type=sa.String(500),
                                  existing_nullable=False)


def downgrade():
    for table in RUN_TABLES:
        with op.batch_alter_table(table) as batch_op:
            batch_op.alter_column("target", type_=sa.String(500),
                                  existing_type=sa.Text(),
                                  existing_nullable=False)
