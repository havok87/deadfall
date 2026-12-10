from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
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
    client_ip as resolved_client_ip,
    parse_trusted_proxies,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

_ALGORITHM = "RS256"
_JWT_ISSUER = "deadfall"
_JWT_AUDIENCE = "deadfall-api"
_TOKEN_EXPIRY_SECONDS = 86400

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"*"}),
    "operator": frozenset(
        {
            "tasks:read",
            "tasks:write",
            "findings:read",
            "findings:write",
            "traffic:read",
            "traffic:write",
            "chat:use",
            "browser:use",
            "approvals:decide",
            "archives:manage",
        }
    ),
    "viewer": frozenset({"tasks:read", "findings:read", "traffic:read"}),
}

ROUTE_PERMISSIONS: dict[str, str] = {
    "POST /api/auth/logout": "auth:session",
    "GET /api/auth/sessions": "auth:session",
    "DELETE /api/auth/sessions/{session_id}": "auth:session",
    "POST /api/auth/change-password": "auth:password",
    "PUT /api/task-archives/storage": "archives:manage",
    "PUT /api/chat-bridge/config": "system:admin",
    "POST /api/browser/session/start": "browser:use",
}


def has_permission(role: str, permission: str) -> bool:
    perms = ROLE_PERMISSIONS.get(str(role or "").strip().lower(), frozenset())
    return "*" in perms or permission in perms


def require_permission(permission: str):
    async def _checker(claims: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
        role = str(claims.get("role") or "admin")
        if not has_permission(role, permission):
            raise HTTPException(status_code=403, detail=f"missing required permission: {permission}")
        return claims

    return _checker

_private_key: bytes | None = None
_public_key: bytes | None = None
_storage_dir: Path | None = None
_cached_key_dir: Path | None = None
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
    configured = os.getenv("DEADFALL_JWT_KEY_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return (_storage_dir or base_dir()) / "keys"


async def initialize_auth(app) -> None:
    global _storage_dir, _private_key, _public_key
    from deadfall.db.connection import pool

    directory = Path(app.state.data_dir)
    app.state.trusted_proxies = parse_trusted_proxies(os.getenv("DEADFALL_TRUSTED_PROXIES", ""))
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
    global _private_key, _public_key, _cached_key_dir
    if _cached_key_dir != _key_dir():
        _private_key = _public_key = None
        _cached_key_dir = _key_dir()
    if _private_key and _public_key:
        return _private_key, _public_key

    key_dir = _key_dir()
    priv_path = key_dir / "auth_private.pem"
    pub_path = key_dir / "auth_public.pem"

    if priv_path.exists():
        private_bytes = priv_path.read_bytes()
        private = serialization.load_pem_private_key(private_bytes, password=None)
        public_bytes = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if pub_path.exists():
            public = serialization.load_pem_public_key(pub_path.read_bytes())
            if public.public_numbers() != private.public_key().public_numbers():
                raise ValueError("signing public and private keys do not match")
        else:
            _write_key(pub_path, public_bytes)
        _private_key, _public_key = private_bytes, public_bytes
        return _private_key, _public_key
    if pub_path.exists():
        raise ValueError("signing private key is missing; refusing to replace an existing public key")

    key_dir.mkdir(parents=True, exist_ok=True)
    legacy = (_storage_dir or base_dir()) / "keys"
    if legacy.resolve() != key_dir.resolve() and (legacy / "auth_private.pem").exists():
        private_bytes = (legacy / "auth_private.pem").read_bytes()
        private = serialization.load_pem_private_key(private_bytes, password=None)
        public_bytes = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if (legacy / "auth_public.pem").exists():
            public = serialization.load_pem_public_key((legacy / "auth_public.pem").read_bytes())
            if public.public_numbers() != private.public_key().public_numbers():
                raise ValueError("legacy signing keys do not match")
        _write_key(priv_path, private_bytes)
        _write_key(pub_path, public_bytes)
        _private_key, _public_key = private_bytes, public_bytes
        return _private_key, _public_key
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_bytes = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_bytes = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _write_key(priv_path, private_bytes)
    _write_key(pub_path, public_bytes)
    _private_key, _public_key = private_bytes, public_bytes

    return _private_key, _public_key


def _write_key(path: Path, content: bytes) -> None:
    # Never truncate existing key material, including a concurrent startup's key.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())


def validate_password(password: str) -> None:
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must be at most 72 UTF-8 bytes")


async def _ensure_admin_user(password_hash: str = "") -> int:
    from deadfall.db.connection import pool

    user_id = await pool().fetchval(
        "INSERT INTO users(username, display_name, role) VALUES('admin', 'Administrator', 'admin') "
        "ON CONFLICT(username) DO UPDATE SET updated_at = users.updated_at RETURNING id"
    )
    if password_hash:
        await pool().execute(
            "INSERT INTO identities(user_id, provider, subject, password_hash) VALUES($1, 'local', 'admin', $2) "
            "ON CONFLICT(provider, subject) DO UPDATE SET password_hash=EXCLUDED.password_hash, updated_at=now()",
            user_id,
            password_hash,
        )
    return int(user_id)


async def revoke_user_sessions(user_id: int) -> None:
    from deadfall.db.connection import pool

    await pool().execute(
        "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        user_id,
    )


async def reset_password(password: str) -> None:
    validate_password(password)
    hashed = await asyncio.to_thread(_hash_password, password)
    await set_setting(_PASSWORD_KEY, hashed)
    try:
        user_id = await _ensure_admin_user(hashed)
        await revoke_user_sessions(user_id)
    except Exception:
        logging.getLogger("deadfall.auth").debug("session revocation skipped during password reset", exc_info=True)


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except (ValueError, UnicodeError):
        return False


def _create_token(
    *,
    sub: str = "admin",
    role: str = "admin",
    session_id: str | None = None,
) -> tuple[TokenResponse, str, datetime]:
    priv, _ = _load_or_generate_keys()
    now = datetime.now(timezone.utc)
    exp_dt = now + timedelta(seconds=_TOKEN_EXPIRY_SECONDS)
    sid = session_id or secrets.token_hex(16)
    payload = {
        "iat": now.timestamp(),
        "exp": exp_dt.timestamp(),
        "sub": sub,
        "iss": _JWT_ISSUER,
        "aud": _JWT_AUDIENCE,
        "jti": sid,
        "role": role,
    }
    token = jwt.encode(payload, priv, algorithm=_ALGORITHM)
    return TokenResponse(token=token, expires_at=exp_dt.isoformat()), sid, exp_dt


async def create_session_token(
    request: Request,
    *,
    username: str = "admin",
    role: str = "admin",
    password_hash: str = "",
) -> TokenResponse:
    from deadfall.db.connection import pool

    resp, sid, exp_dt = _create_token(sub=username, role=role)
    user_id = await _ensure_admin_user(password_hash)
    client_ip = resolved_client_ip(request, getattr(request.app.state, "trusted_proxies", ()))
    ua = (request.headers.get("user-agent") or "")[:300]
    token_hash = hashlib.sha256(resp.token.encode("utf-8")).hexdigest()
    await pool().execute(
        "INSERT INTO sessions(id, user_id, token_hash, ip, user_agent, expires_at) "
        "VALUES($1, $2, $3, $4, $5, $6)",
        sid,
        user_id,
        token_hash,
        client_ip,
        ua,
        exp_dt,
    )
    return resp


def verify_token(token: str) -> dict[str, Any]:
    _, pub = _load_or_generate_keys()
    return jwt.decode(
        token,
        pub,
        algorithms=[_ALGORITHM],
        issuer=_JWT_ISSUER,
        audience=_JWT_AUDIENCE,
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )


async def require_auth(request: Request) -> dict[str, Any]:
    auth_header = request.headers.get("authorization", "")
    token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
    if not token:
        token = request.query_params.get("token", "") or request.cookies.get("deadfall_token", "")
    if not token:
        raise HTTPException(status_code=401, detail="Missing or invalid token")
    try:
        claims = verify_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

    sid = claims.get("jti")
    if sid:
        from deadfall.db.connection import pool

        row = await pool().fetchrow(
            "SELECT s.id, s.revoked_at, s.expires_at, u.disabled, u.role "
            "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1",
            str(sid),
        )
        if not row or row["revoked_at"] is not None or row["disabled"] or row["expires_at"] <= datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail="Session revoked or expired")
        claims["role"] = row["role"]
        await pool().execute("UPDATE sessions SET last_seen_at = now() WHERE id = $1", str(sid))
    return claims


@router.post("/init")
async def init_password(body: InitRequest, request: Request) -> TokenResponse:
    from deadfall.db.connection import pool

    existing = await get_setting(_PASSWORD_KEY)
    if existing is not None:
        raise HTTPException(status_code=403, detail="Password already initialized")
    expected = getattr(request.app.state, "setup_token", "")
    if not expected or not secrets.compare_digest(expected, body.setup_token):
        raise HTTPException(403, "Invalid setup token; see the server startup log")
    try:
        validate_password(body.password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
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
    return await create_session_token(request, password_hash=hashed)


@router.post("/login")
async def login(body: LoginRequest, request: Request) -> TokenResponse:
    client_ip = resolved_client_ip(request, getattr(request.app.state, "trusted_proxies", ()))
    allowed, retry_after = _progressive_check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429, detail="Too many failed attempts", headers={"Retry-After": str(retry_after)}
        )

    stored_hash = await get_setting(_PASSWORD_KEY)
    if stored_hash is None:
        raise HTTPException(status_code=403, detail="Password not initialized")

    if not _verify_password(body.password, stored_hash):
        _progressive_failure(client_ip)
        raise HTTPException(status_code=401, detail="Invalid password")

    _progressive_success(client_ip)
    return await create_session_token(request, password_hash=stored_hash)


@router.post("/logout")
async def logout(claims: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    from deadfall.db.connection import pool

    sid = claims.get("jti")
    if sid:
        await pool().execute(
            "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
            str(sid),
        )
    return {"ok": True}


@router.get("/sessions")
async def list_sessions(claims: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    from deadfall.db.connection import pool

    current_sid = str(claims.get("jti") or "")
    rows = await pool().fetch(
        "SELECT s.id, s.ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at "
        "FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE u.username = $1 AND s.revoked_at IS NULL AND s.expires_at > now() "
        "ORDER BY s.last_seen_at DESC",
        str(claims.get("sub") or "admin"),
    )
    return {
        "sessions": [
            {
                "id": r["id"],
                "ip": r["ip"],
                "user_agent": r["user_agent"],
                "created_at": r["created_at"].isoformat() if r["created_at"] else "",
                "last_seen_at": r["last_seen_at"].isoformat() if r["last_seen_at"] else "",
                "expires_at": r["expires_at"].isoformat() if r["expires_at"] else "",
                "current": r["id"] == current_sid,
            }
            for r in rows
        ]
    }


@router.delete("/sessions/{session_id}")
async def revoke_session(session_id: str, claims: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    from deadfall.db.connection import pool

    updated = await pool().fetchval(
        "UPDATE sessions s SET revoked_at = now() "
        "FROM users u WHERE s.user_id = u.id AND s.id = $1 AND u.username = $2 AND s.revoked_at IS NULL "
        "RETURNING s.id",
        session_id,
        str(claims.get("sub") or "admin"),
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Session not found")
    return {"ok": True, "revoked": session_id}


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest, _claims: dict[str, Any] = Depends(require_auth)
) -> dict[str, str]:
    stored_hash = await get_setting(_PASSWORD_KEY)
    if stored_hash is None or not _verify_password(body.old_password, stored_hash):
        raise HTTPException(status_code=401, detail="Invalid current password")
    try:
        await reset_password(body.new_password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"status": "ok"}


@router.get("/status")
async def status() -> StatusResponse:
    stored_hash = await get_setting(_PASSWORD_KEY)
    return StatusResponse(initialized=stored_hash is not None, locked=False)
