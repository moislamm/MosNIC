"""Config drift pure modules (1.29.0): normalisation, scored diff,
golden rules, collector registry. All pure — no DB, no network.

The orchestration (run_nightly_collection, collect_device,
import_config, …) lives in .orchestration and is re-exported here:
a module and a package cannot share the name `config_drift` (the
package shadows services/config_drift.py), so the orchestration
file moved inside the package. Importers keep using
`from backend.app.services import config_drift as drift_svc`.
"""
from . import golden, normalise, scored
from .collectors import (
    CollectError, CollectResult, Collector, COLLECTOR_REGISTRY,
    SUPPORTED_FAMILIES, get_collector, list_families,
    register_collector, resolve_collector_family,
    suggest_collector_family, opnsense_client,
)
from .orchestration import (
    COLLECTION_TIMEOUT_SECONDS, FAMILY_GOLDEN_ROLE,
    _baseline_clean, _get_baseline, _set_baseline,
    approve_finding_as_baseline, build_config_drift_report,
    collect_device, dismiss_finding, drift_enabled,
    drift_retention_days, drift_schedule, execute_run, import_config,
    mask_config_text, purge_old_configs, resolve_credential,
    run_nightly_collection, start_run,
)

# Phase 2 (1.29.0): importing the vendor models registers every
# collector. Imported LAST, after the registry and orchestration
# above, so no vendor module can hit a half-initialised registry
# (and so a vendor import failure cannot break the pure modules).
from . import vendors  # noqa: F401,E402

__all__ = [
    "golden", "normalise", "scored",
    "CollectError", "CollectResult", "Collector", "COLLECTOR_REGISTRY",
    "SUPPORTED_FAMILIES", "get_collector", "list_families",
    "register_collector", "resolve_collector_family",
    "suggest_collector_family", "opnsense_client",
    "COLLECTION_TIMEOUT_SECONDS", "FAMILY_GOLDEN_ROLE",
    "_baseline_clean", "_get_baseline", "_set_baseline",
    "approve_finding_as_baseline", "build_config_drift_report",
    "collect_device", "dismiss_finding", "drift_enabled",
    "drift_retention_days", "drift_schedule", "execute_run",
    "import_config", "mask_config_text", "purge_old_configs",
    "resolve_credential", "run_nightly_collection", "start_run",
]
