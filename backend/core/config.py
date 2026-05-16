"""Central runtime configuration for the local desktop backend."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from backend.utils.security import APP_NAME, APP_VERSION


def _default_data_dir() -> Path:
    configured = os.environ.get("PSL_LOCAL_DATA_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    base = (os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")) if os.environ.get("PSL_DESKTOP_MODE") == "1" else None
    if base:
        return Path(base) / "Password Security Lab" / "data"
    return Path(__file__).resolve().parents[2] / "data"


def _sqlite_url_for(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


@dataclass(frozen=True)
class Settings:
    app_name: str = APP_NAME
    app_version: str = APP_VERSION
    database_echo: bool = os.environ.get("DATABASE_ECHO", "").lower() in {"1", "true", "yes"}
    strict_safety_mode_default: bool = True

    @property
    def local_data_dir(self) -> Path:
        return _default_data_dir()

    @property
    def reports_dir(self) -> Path:
        return self.local_data_dir / "reports"

    @property
    def exports_dir(self) -> Path:
        return self.local_data_dir / "exports"

    @property
    def logs_dir(self) -> Path:
        return self.local_data_dir / "logs"

    @property
    def diagnostics_dir(self) -> Path:
        return self.local_data_dir / "diagnostics"

    @property
    def sqlite_database_path(self) -> Path:
        return self.local_data_dir / "password_security_lab.db"

    @property
    def database_url(self) -> str:
        return os.environ.get("DATABASE_URL") or _sqlite_url_for(self.sqlite_database_path)

    @property
    def database_engine_name(self) -> str:
        url = self.database_url.lower()
        if url.startswith("sqlite"):
            return "sqlite"
        if url.startswith("postgresql"):
            return "postgresql"
        return "other"

    def ensure_directories(self) -> None:
        for path in [self.local_data_dir, self.reports_dir, self.exports_dir, self.logs_dir, self.diagnostics_dir]:
            path.mkdir(parents=True, exist_ok=True)


settings = Settings()
