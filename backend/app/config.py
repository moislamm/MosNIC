"""MosNIC settings. Hard lesson: DATABASE_URL must be postgresql+psycopg2://
everywhere — SQLAlchemy defaults bare postgresql:// to psycopg v3, which is
NOT installed. The validator rewrites a bare scheme defensively."""
from __future__ import annotations

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = "MosNIC"
    # Keep this line's exact `APP_VERSION: str = "x.y.z"` shape:
    # scripts/make-bundle.sh greps the version out of this file.
    # The VERSION file at the repo root is the authority — keep this
    # default in sync with it (backend/app/version.py reads it).
    APP_VERSION: str = "1.38.0"
    DEBUG: bool = False

    DATABASE_URL: str = "postgresql+psycopg2://nnic:nnic@localhost:5432/nnic"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    SECRET_KEY: str = "change-me-in-production-use-a-long-random-secret"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    CORS_ORIGINS: str = "http://localhost:3000,http://localhost:8080"

    ALLOWED_TARGET_NETWORKS: str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    # Scanning scope (backend/app/services/scope.py): env fallbacks for
    # the settings-table keys. INERT since 2026-11-29 (public scope
    # checks removed): ALLOWED_TARGET_NETWORKS / ALLOW_PUBLIC_TARGETS
    # are read but never enforced; MAX_SCAN_HOSTS still is.
    ALLOW_PUBLIC_TARGETS: bool = False
    MAX_SCAN_HOSTS: int = 1024
    MAX_CONCURRENT_SCANS: int = 3
    NMAP_PATH: str = "nmap"
    SCAN_OUTPUT_DIR: str = "/tmp/mosnic/scans"
    REPORTS_DIR: str = "/tmp/mosnic/reports"

    # Nuclei (scanner/nuclei_runner.py). NUCLEI_PATH is the binary inside
    # the nmap-scanner image (installed by scanner/Dockerfile); the
    # templates live in the nnic_nuclei_templates volume, mounted at
    # NUCLEI_TEMPLATES_DIR. NUCLEI_TIMEOUT_SECONDS bounds one Nuclei run.
    NUCLEI_PATH: str = "nuclei"
    NUCLEI_TEMPLATES_DIR: str = "/nuclei-templates"
    NUCLEI_TIMEOUT_SECONDS: int = 1800

    # Vulnerability-data updater (services/vuln_updates.py, 1.7.0):
    # nightly Beat run time (VULN_UPDATE_HOUR/MINUTE in .env; the
    # scheduler reads them at import, so a change needs a scheduler
    # restart). NVD_API_KEY is the env fallback for the optional
    # user-supplied NVD API key — the settings-table `nvd_api_key`
    # row wins over this when set. No key is ever signed up for.
    VULN_UPDATE_HOUR: int = 3
    VULN_UPDATE_MINUTE: int = 0
    NVD_API_KEY: str = ""

    # Safe upgrades (workstream 1): release bundles live in
    # RELEASES_DIR (default <project>/releases — relative paths
    # resolve against the project root). RELEASE_SOURCE_URL is empty
    # by default (= local bundles only); when set it must serve a
    # manifest JSON {version, release_notes?, bundle_url?} — there is
    # no remote update server. SNAPSHOTS_DIR overrides the canonical
    # project snapshots/ store. UPGRADER_URL is the upgrader sidecar
    # inside the Docker network (UPGRADER_CONTRACT.md §1).
    RELEASES_DIR: str = "releases"
    RELEASE_SOURCE_URL: str = ""
    SNAPSHOTS_DIR: str = ""
    UPGRADER_URL: str = "http://upgrader:8899"

    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_USE_TLS: bool = True
    SMTP_FROM: str = "mosnic@example.com"

    # RADIUS authentication (backend/app/services/radius.py). These are
    # the env fallbacks; rows in the settings table override them.
    # RADIUS_ROLE_MAP is a JSON object, e.g.
    # {"NetAdmins": "senior", "Admins": "superadmin"}.
    RADIUS_ENABLED: bool = False
    RADIUS_HOST: str = ""
    RADIUS_PORT: int = 1812
    RADIUS_SECRET: str = ""
    RADIUS_TIMEOUT: int = 5
    RADIUS_RETRIES: int = 2
    RADIUS_ROLE_MAP: str = "{}"

    # TACACS+ authentication (backend/app/services/tacacs.py) and
    # Entra ID SSO (backend/app/services/entra.py): env fallbacks,
    # settings-table rows override. ENTRA_AUTHORITY_BASE_URL is an
    # env-only override (fake-IdP harness); it is not a setting.
    TACACS_ENABLED: bool = False
    TACACS_HOST: str = ""
    TACACS_PORT: int = 49
    TACACS_SECRET: str = ""
    TACACS_AUTH_TYPE: str = "pap"
    TACACS_TIMEOUT: int = 5
    TACACS_RETRIES: int = 2
    TACACS_ROLE_MAP: str = "{}"
    TACACS_ROLE_ATTR: str = "mosnic-role"
    TACACS_PRIV_MAP: str = "{}"
    ENTRA_ENABLED: bool = False
    ENTRA_TENANT_ID: str = ""
    ENTRA_CLIENT_ID: str = ""
    ENTRA_CLIENT_SECRET: str = ""
    ENTRA_PUBLIC_BASE_URL: str = "https://192.168.1.23:8443"
    ENTRA_ROLE_MAP: str = "{}"
    ENTRA_AUTHORITY_BASE_URL: str = ""

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def _force_psycopg2_driver(cls, v):
        if isinstance(v, str) and v.startswith("postgresql://"):
            return "postgresql+psycopg2://" + v[len("postgresql://"):]
        return v

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def allowed_networks_list(self) -> list[str]:
        return [n.strip() for n in self.ALLOWED_TARGET_NETWORKS.split(",") if n.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
