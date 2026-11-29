"""Merge the two Round 2 Alembic heads (coordinator, 2026-11-28).

Revision ID: 0024
Revises: 0019, 0023 (merge — no schema changes)

Round 2 branched four migrations off 0017: 0019 (schedule time / OUI),
0020 (inventory views), 0022 (seed discovery) and 0023 (merge of
0020+0022). That left two heads, 0019 and 0023, so `alembic upgrade
head` failed with "Multiple head revisions are present" and deploys
had to use `alembic upgrade heads`. This revision merges the two
heads into one; after it, `alembic upgrade head` works again.

No schema changes, no data changes — pure merge point. Downgrade
returns to the two-head state (down_revision 0019 only, so the
downgrade path keeps 0023 as a head).
"""
revision = "0024"
down_revision = ("0019", "0023")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
