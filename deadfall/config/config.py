from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlencode


@dataclass
class DatabaseConfig:
    dsn: str = ""
    host: str = ""
    port: int = 0
    user: str = ""
    password: str = ""
    dbname: str = ""
    sslmode: str = ""

    def build_dsn(self) -> str:
        host = self.host or "127.0.0.1"
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = self.port or 5432
        ssl = self.sslmode or "disable"
        userinfo = ""
        if self.user:
            userinfo = quote(self.user, safe="")
            if self.password:
                userinfo += f":{quote(self.password, safe='')}"
            userinfo += "@"
        return f"postgres://{userinfo}{host}:{port}/{quote(self.dbname, safe='')}?{urlencode({'sslmode': ssl})}"


@dataclass
class Config:
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    skill_dir: str = ""


def base_dir() -> Path:
    return Path(os.environ.get("DEADFALL_HOME", ".")).resolve()


def config_path() -> Path:
    env = os.environ.get("DEADFALL_CONFIG", "").strip()
    if env:
        return Path(env)
    candidates = [Path.cwd() / "config.json", base_dir() / "config.json"]
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


def load() -> Config:
    path = config_path()
    if not path.exists():
        return Config()
    raw = json.loads(path.read_text())
    db_raw = raw.get("database", {})
    db = DatabaseConfig(
        dsn=db_raw.get("dsn", ""),
        host=db_raw.get("host", ""),
        port=db_raw.get("port", 0),
        user=db_raw.get("user", ""),
        password=db_raw.get("password", ""),
        dbname=db_raw.get("dbname", ""),
        sslmode=db_raw.get("sslmode", ""),
    )
    return Config(database=db, skill_dir=raw.get("skill_dir", ""))


def postgres_dsn() -> tuple[str, str]:
    env = os.environ.get("DEADFALL_PG_DSN", "").strip()
    if env:
        return env, "environment variable DEADFALL_PG_DSN"
    cfg = load()
    db = cfg.database
    if db.dsn.strip():
        return db.dsn.strip(), f"config file {config_path()} (database.dsn)"
    if db.host or db.dbname or db.user:
        return db.build_dsn(), f"config file {config_path()} (database fields)"
    raise RuntimeError(
        f"no database config found: the environment variable DEADFALL_PG_DSN is not set, "
        f"and config file {config_path()} provides no database (dsn or host/user/dbname). "
        f"Create the config file or set the environment variable and retry"
    )


def skill_dir() -> Path:
    env = os.environ.get("DEADFALL_SKILL_DIR", "").strip()
    if env:
        d = Path(env)
    else:
        cfg = load()
        if cfg.skill_dir.strip():
            d = Path(cfg.skill_dir.strip())
        else:
            d = base_dir() / "skills"
            bundled = Path(__file__).resolve().parents[1] / "bundled" / "skills"
            if not d.exists() and bundled.is_dir():
                import shutil

                shutil.copytree(bundled, d)
    d.mkdir(parents=True, exist_ok=True)
    return d.resolve()


def redact(dsn: str) -> str:
    from urllib.parse import urlparse, urlunparse

    parsed = urlparse(dsn)
    if parsed.password:
        netloc = f"{parsed.username}:****@{parsed.hostname}"
        if parsed.port:
            netloc += f":{parsed.port}"
        return urlunparse(parsed._replace(netloc=netloc))
    return dsn
