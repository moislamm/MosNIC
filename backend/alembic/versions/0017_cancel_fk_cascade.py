"""Cancel support + device-delete FK fixes (FIX-2, 2026-11-28).

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-28

Two changes, both from live findings in Verification Pass 2:

1. scans.celery_task_id (String, nullable): the Celery task id for a
   scan's run_scan task, stored at enqueue time so POST
   /scans/{id}/cancel can revoke a still-queued task. The cancel
   endpoint + runner flag are the real stop mechanism (see
   backend/app/api/v1/scans.py cancel_scan and
   scanner/nmap_runner._require_not_cancelled); this column only
   lets the endpoint revoke before the task starts.

2. Device-referencing history FKs: DELETE FROM devices failed with
   `posture_history_device_id_fkey` once a completed scan had
   written posture rows, because posture_history.device_id had a
   plain FK with no ON DELETE action — so the scale-proof cleanup
   (DELETE ... WHERE notes='SCALE-TEST-20261128') was blocked. The
   same latent block existed on the other two device-referencing
   history/proof tables, fixed here in the same migration:
     * posture_history.device_id      -> ON DELETE CASCADE
       (posture rows are derived from the device and die with it,
       same as ports / device_history, which already cascade)
     * vulnerability_findings.device_id -> ON DELETE SET NULL
       (findings are KEPT even when the device is removed — the
       class docstring already said so, but the bare FK made the
       delete fail instead; the host IP stays on the row)
     * metasploit_sessions.device_id  -> ON DELETE SET NULL
       (a session is proof of a run, kept with its scan link)

   Postgres-only DDL (drop/create foreign key): the SQLite executed
   guard in tests/test_migrations_downgrade.py cannot run
   drop_constraint, so this migration is verified by offline SQL
   rendering (`alembic upgrade 0017 --sql`) + the model-level FK
   test in tests/test_scan_cancel.py (SQLite enforces the same
   ondelete actions from the models). Downgrade restores the three
   FKs without an ON DELETE action and drops scans.celery_task_id.
"""
revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column("scans", sa.Column("celery_task_id", sa.String(255), nullable=True))
    # posture_history.device_id -> ON DELETE CASCADE
    op.drop_constraint("posture_history_device_id_fkey", "posture_history", type_="foreignkey")
    op.create_foreign_key("posture_history_device_id_fkey", "posture_history", "devices",
                          ["device_id"], ["id"], ondelete="CASCADE")
    # vulnerability_findings.device_id -> ON DELETE SET NULL
    op.drop_constraint("vulnerability_findings_device_id_fkey", "vulnerability_findings",
                       type_="foreignkey")
    op.create_foreign_key("vulnerability_findings_device_id_fkey", "vulnerability_findings",
                          "devices", ["device_id"], ["id"], ondelete="SET NULL")
    # metasploit_sessions.device_id -> ON DELETE SET NULL
    op.drop_constraint("metasploit_sessions_device_id_fkey", "metasploit_sessions",
                       type_="foreignkey")
    op.create_foreign_key("metasploit_sessions_device_id_fkey", "metasploit_sessions",
                          "devices", ["device_id"], ["id"], ondelete="SET NULL")


def downgrade() -> None:
    op.drop_constraint("metasploit_sessions_device_id_fkey", "metasploit_sessions",
                       type_="foreignkey")
    op.create_foreign_key("metasploit_sessions_device_id_fkey", "metasploit_sessions",
                          "devices", ["device_id"], ["id"])
    op.drop_constraint("vulnerability_findings_device_id_fkey", "vulnerability_findings",
                       type_="foreignkey")
    op.create_foreign_key("vulnerability_findings_device_id_fkey", "vulnerability_findings",
                          "devices", ["device_id"], ["id"])
    op.drop_constraint("posture_history_device_id_fkey", "posture_history", type_="foreignkey")
    op.create_foreign_key("posture_history_device_id_fkey", "posture_history", "devices",
                          ["device_id"], ["id"])
    op.drop_column("scans", "celery_task_id")
