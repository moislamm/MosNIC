"""Scan by name: store the expanded target list on the scan row.

Revision ID: 0026
Revises: 0025 (single head)

What it adds:
1. ``scans.expanded_targets``: a JSON list (NULL = not stored) holding
   the EXPANDED, nmap-ready target list for the scan, computed at
   creation time by backend/app/services/scope.py::expand_targets:
   CIDR / IP / range entries verbatim, name entries (PQDN / FQDN /
   domain / wildcard) replaced by their resolved IPs. The runner
   scans this list — it never re-resolves names at run time in a way
   that could change scope (see the design decision in scope.py).
   Scheduled scans store the NAME form in ``targets`` and leave this
   NULL: run_scan computes and stores the expansion on every run, so
   a schedule tracks a changing domain and the re-expansion is
   re-validated against the CURRENT scope at run time.

Data moves: none — existing rows keep NULL (legacy rows are expanded
at run time by run_scan, exactly as scheduled scans are).

No new setting row is created by DDL: the DNS settings
(dns_search_domain, dns_server) are plain settings-table keys with
defaults in backend/app/api/v1/settings.py, like the other scope
keys — no migration needed for them.
"""

revision = "0026"
down_revision = "0025"

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.add_column("scans", sa.Column("expanded_targets", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("scans", "expanded_targets")
