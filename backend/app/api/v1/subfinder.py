"""subfinder engine router (MosNIC 1.14.0) — thin wrapper over the generic engine-router factory (see _engine_factory.py)."""
from ._engine_factory import make_engine_router

router = make_engine_router("subfinder")
