"""Shared slowapi Limiter — imported by main.py and by routers that need
rate limits (auth login, scan start). One instance, registered as
app.state.limiter in main.py.

MOSNIC_DISABLE_RATE_LIMITS=1 disables all limits. It exists ONLY for
the test suite (tests/conftest.py sets it): the in-memory bucket is
shared across the whole pytest process, so a suite that logs in and
creates scans often trips the 30/min login and 20/min scan limits
with 429s — a harness artifact, not a production bug. Production
default: limits ON (env unset)."""
import os

from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(
    key_func=get_remote_address,
    enabled=os.environ.get("MOSNIC_DISABLE_RATE_LIMITS") != "1",
)
