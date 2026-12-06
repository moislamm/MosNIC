"""SSH engine endpoints (1.28.0 authenticated deep scan).

Generic-factory router — no hand-written per-method router (brief
§3.1). The `_require_enabled` 403 gate and the ssh.* RBAC gates
come from the factory.
"""
from backend.app.api.v1._engine_factory import make_engine_router

router = make_engine_router("ssh")
