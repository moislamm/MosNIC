"""netexec engine router (MosNIC 1.32.0) — thin wrapper over the generic engine-router factory (see _engine_factory.py). Tier gating (pentest.netexec.*), the policy check, the confirmation gate and transient-credential handling live in the factory's netexec branches."""
from ._engine_factory import make_engine_router

router = make_engine_router("netexec")
