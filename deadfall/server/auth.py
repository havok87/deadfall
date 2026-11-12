from __future__ import annotations

import time
import asyncio
import logging
import secrets
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import bcrypt
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from deadfall.config.config import base_dir
from deadfall.db.settings import get_setting, set_setting
from deadfall.server.login_limit import (
    check_limit as _progressive_check,
    record_failure as _progressive_failure,
    record_success as _progressive_success,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

_ALGORITHM = "RS256"
_TOKEN_EXPIRY_SECONDS = 86400
_RATE_LIMIT_WINDOW = 60
_RATE_LIMIT_MAX_ATTEMPTS = 5

_failed_attempts: dict[str, list[float]] = defaultdict(list)

_private_key: bytes | None = None
_public_key: bytes | None = None
_storage_dir: Path | None = None
_PASSWORD_KEY = "auth.password_hash"


class InitRequest(BaseModel):
    password: str
    setup_token: str = ""


class LoginRequest(BaseModel):
    password: str


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str


class TokenResponse(BaseModel):
    token: str
    expires_at: str


class StatusResponse(BaseModel):
    initialized: bool
    locked: bool


def _key_dir() -> Path:
    return (_storage_dir or base_dir()) / "keys"


async def initialize_auth(app) -> None:
    global _storage_dir, _private_key, _public_key
    from deadfall.db.connection import pool

    directory = Path(app.state.data_dir)
    if directory != _storage_dir:
        _private_key = _public_key = None
        _storage_dir = directory
    await pool().execute(
        "INSERT INTO settings(key,value) SELECT 'auth.password_hash',value FROM settings "
        "WHERE key='password_hash' ON CONFLICT(key) DO NOTHING"
    )
    _load_or_generate_keys()
    app.state.setup_token = ""
    if not await get_setting(_PASSWORD_KEY):
        app.state.setup_token = secrets.token_hex(16)
        logging.getLogger("deadfall.auth").info("Setup token for /setup: %s", app.state.setup_token)


def _load_or_generate_keys() -> tuple[bytes, bytes]:
    global _private_key, _public_key
    if _private_key and _public_key:
        return _private_key, _public_key

    key_dir = _key_dir()
    priv_path = key_dir / "auth_private.pem"
    pub_path = key_dir / "auth_public.pem"

    if priv_path.exists() and pub_path.exists():
        _private_key = priv_path.read_bytes()
        _public_key = pub_path.read_bytes()
        return _private_key, _public_key

    key_dir.mkdir(parents=True, exist_ok=True)
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _private_key = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _public_key = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(_private_key)
    pub_path.write_bytes(_public_key)
    priv_path.chmod(0o600)

    return _private_key, _public_key


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())


def _create_token() -> TokenResponse:
    priv, _ = _load_or_generate_keys()
    now = datetime.now(timezone.utc)
    exp = now.timestamp() + _TOKEN_EXPIRY_SECONDS
    payload = {"iat": now.timestamp(), "exp": exp, "sub": "admin"}
    token = jwt.encode(payload, priv, algorithm=_ALGORITHM)
    return TokenResponse(
        token=token,
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
    )


def _check_rate_limit(client_ip: str) -> None:
    now = time.time()
    cutoff = now - _RATE_LIMIT_WINDOW
    _failed_attempts[client_ip] = [t for t in _failed_attempts[client_ip] if t > cutoff]
    if len(_failed_attempts[client_ip]) >= _RATE_LIMIT_MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Too many failed attempts")


def verify_token(token: str) -> dict[str, Any]:
    _, pub = _load_or_generate_keys()
    return jwt.decode(token, pub, algorithms=[_ALGORITHM])


async def require_auth(request: Request) -> dict[str, Any]:
    auth_header = request.headers.get("authorization", "")
    token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
    if not token:
        token = request.query_params.get("token", "") or request.cookies.get("deadfall_token", "")
    if not token:
        raise HTTPException(status_code=401, detail="Missing or invalid token")
    try:
        return verify_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


@router.post("/init")
async def init_password(body: InitRequest, request: Request) -> TokenResponse:
    from deadfall.db.connection import pool

    existing = await get_setting(_PASSWORD_KEY)
    if existing is not None:
        raise HTTPException(status_code=403, detail="Password already initialized")
    expected = getattr(request.app.state, "setup_token", "")
    if not expected or not secrets.compare_digest(expected, body.setup_token):
        raise HTTPException(403, "Invalid setup token; see the server startup log")
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    hashed = await asyncio.to_thread(_hash_password, body.password)
    claimed = await pool().fetchval(
        "INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO NOTHING RETURNING key",
        _PASSWORD_KEY,
        hashed,
    )
    if not claimed:
        raise HTTPException(403, "Password already initialized")
    request.app.state.setup_token = ""
    _load_or_generate_keys()
    return _create_token()


@router.post("/login")
async def login(body: LoginRequest, request: Request) -> TokenResponse:
    client_ip = request.client.host if request.client else "unknown"
    _check_rate_limit(client_ip)
    allowed, retry_after = _progressive_check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429, detail="Too many failed attempts", headers={"Retry-After": str(retry_after)}
        )

    stored_hash = await get_setting(_PASSWORD_KEY)
    if stored_hash is None:
        raise HTTPException(status_code=403, detail="Password not initialized")

    if not _verify_password(body.password, stored_hash):
        _failed_attempts[client_ip].append(time.time())
        _progressive_failure(client_ip)
        raise HTTPException(status_code=401, detail="Invalid password")

    _failed_attempts.pop(client_ip, None)
    _progressive_success(client_ip)
    return _create_token()


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest, _claims: dict[str, Any] = Depends(require_auth)
) -> dict[str, str]:
    stored_hash = await get_setting(_PASSWORD_KEY)
    if stored_hash is None or not _verify_password(body.old_password, stored_hash):
        raise HTTPException(status_code=401, detail="Invalid current password")
    if len(body.new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    await set_setting(_PASSWORD_KEY, await asyncio.to_thread(_hash_password, body.new_password))
    return {"status": "ok"}


@router.get("/status")
async def status() -> StatusResponse:
    stored_hash = await get_setting(_PASSWORD_KEY)
    return StatusResponse(initialized=stored_hash is not None, locked=False)
