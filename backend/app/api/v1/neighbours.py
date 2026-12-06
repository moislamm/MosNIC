"""neighbours engine router (MosNIC 1.27.0 Deep Discovery) — thin wrapper over the generic engine-router factory (see _engine_factory.py)."""
from ._engine_factory import make_engine_router

router = make_engine_router("neighbours")
