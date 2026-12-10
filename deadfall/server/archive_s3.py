"""Optional encrypted S3 task archive storage backend using pure-Python SigV4 + httpx (PARITY-036)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

_ENC_MAGIC = b"DFENC1"
_NONCE_LEN = 12
_STORAGE_SETTING_KEY = "archive.storage_config"
_MASK = "__masked__"
VALID_ENCRYPTION_MODES = frozenset({"", "aes256-gcm", "SSE-S3", "SSE-KMS"})


def _derive_aes_key(key_b64: str) -> bytes:
    raw_str = str(key_b64 or "").strip()
    if not raw_str:
        raise ValueError("encryption_key_b64 is required for aes256-gcm mode")
    try:
        raw = base64.b64decode(raw_str, validate=True)
    except Exception:
        raw = raw_str.encode("utf-8")
    if len(raw) == 32:
        return raw
    return hashlib.sha256(raw).digest()


def encrypt_archive_bytes(data: bytes, key_b64: str) -> bytes:
    """Encrypt archive bytes at rest with AES-256-GCM (magic DFENC1 + 12B nonce + ciphertext+tag)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _derive_aes_key(key_b64)
    nonce = secrets.token_bytes(_NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, data, _ENC_MAGIC)
    return _ENC_MAGIC + nonce + ct


def decrypt_archive_bytes(blob: bytes, key_b64: str) -> bytes:
    """Decrypt AES-256-GCM archive bytes produced by encrypt_archive_bytes()."""
    if not blob.startswith(_ENC_MAGIC) or len(blob) <= len(_ENC_MAGIC) + _NONCE_LEN + 16:
        raise ValueError("invalid encrypted archive header")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _derive_aes_key(key_b64)
    offset = len(_ENC_MAGIC)
    nonce = blob[offset : offset + _NONCE_LEN]
    ct = blob[offset + _NONCE_LEN :]
    return AESGCM(key).decrypt(nonce, ct, _ENC_MAGIC)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_s3_request(
    *,
    method: str,
    url: str,
    region: str,
    access_key: str,
    secret_key: str,
    payload_sha256: str,
    extra_headers: dict[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers for an S3 HTTP request."""
    ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")

    parsed = urlsplit(url)
    host = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")
    canonical_qs = parsed.query

    headers: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_sha256,
        "x-amz-date": amz_date,
    }
    for k, v in (extra_headers or {}).items():
        headers[k.lower().strip()] = str(v).strip()

    sorted_keys = sorted(headers.keys())
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join(
        [method.upper(), canonical_uri, canonical_qs, canonical_headers, signed_headers, payload_sha256]
    )

    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


@dataclass
class S3ArchiveConfig:
    backend: str = "local"
    bucket: str = ""
    prefix: str = "deadfall/archives/"
    region: str = "us-east-1"
    endpoint_url: str = ""
    access_key_id: str = ""
    secret_access_key: str = ""
    encryption_mode: str = "aes256-gcm"
    encryption_key_b64: str = ""
    kms_key_id: str = ""

    def is_s3_active(self) -> bool:
        return (
            self.backend == "s3"
            and bool(self.bucket.strip())
            and bool(self.access_key_id.strip())
            and bool(self.secret_access_key.strip())
        )

    def object_url(self, key: str) -> str:
        clean_key = key.lstrip("/")
        if self.endpoint_url:
            base = self.endpoint_url.rstrip("/")
            return f"{base}/{self.bucket}/{clean_key}"
        return f"https://{self.bucket}.s3.{self.region}.amazonaws.com/{clean_key}"

    def make_key(self, task_id: int) -> str:
        pfx = self.prefix.strip("/")
        name = f"task_{task_id}.tar.zst"
        if self.encryption_mode == "aes256-gcm":
            name += ".enc"
        return f"{pfx}/{name}" if pfx else name

    def public_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "bucket": self.bucket,
            "prefix": self.prefix,
            "region": self.region,
            "endpoint_url": self.endpoint_url,
            "access_key_id": self.access_key_id,
            "secret_access_key": _MASK if self.secret_access_key else "",
            "secret_key_set": bool(self.secret_access_key),
            "encryption_mode": self.encryption_mode,
            "encryption_key_set": bool(self.encryption_key_b64),
            "encryption_key_b64": _MASK if self.encryption_key_b64 else "",
            "kms_key_id": self.kms_key_id,
            "configured": self.is_s3_active(),
        }


def _from_dict(raw: dict[str, Any]) -> S3ArchiveConfig:
    return S3ArchiveConfig(
        backend="s3" if str(raw.get("backend") or "local").strip().lower() == "s3" else "local",
        bucket=str(raw.get("bucket") or os.getenv("DEADFALL_ARCHIVE_S3_BUCKET", "")).strip(),
        prefix=str(raw.get("prefix") or os.getenv("DEADFALL_ARCHIVE_S3_PREFIX", "deadfall/archives/")).strip(),
        region=str(raw.get("region") or os.getenv("DEADFALL_ARCHIVE_S3_REGION", "us-east-1")).strip() or "us-east-1",
        endpoint_url=str(raw.get("endpoint_url") or os.getenv("DEADFALL_ARCHIVE_S3_ENDPOINT", "")).strip(),
        access_key_id=str(raw.get("access_key_id") or os.getenv("DEADFALL_ARCHIVE_S3_ACCESS_KEY", "")).strip(),
        secret_access_key=str(raw.get("secret_access_key") or os.getenv("DEADFALL_ARCHIVE_S3_SECRET_KEY", "")).strip(),
        encryption_mode=str(
            raw["encryption_mode"] if "encryption_mode" in raw and raw["encryption_mode"] is not None else "aes256-gcm"
        ).strip(),
        encryption_key_b64=str(raw.get("encryption_key_b64") or os.getenv("DEADFALL_ARCHIVE_ENC_KEY", "")).strip(),
        kms_key_id=str(raw.get("kms_key_id") or "").strip(),
    )


async def load_s3_config() -> S3ArchiveConfig:
    from deadfall.db.settings import get_setting

    raw = await get_setting(_STORAGE_SETTING_KEY)
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = {}
    return _from_dict(raw if isinstance(raw, dict) else {})


async def save_s3_config(body: dict[str, Any]) -> S3ArchiveConfig:
    from deadfall.db.settings import set_setting

    current = await load_s3_config()
    backend = str(body.get("backend", current.backend) or "local").strip().lower()
    if backend not in ("local", "s3"):
        raise ValueError("backend must be 'local' or 's3'")
    enc_mode = str(body.get("encryption_mode", current.encryption_mode) or "").strip()
    if enc_mode not in VALID_ENCRYPTION_MODES:
        raise ValueError("encryption_mode must be '', 'aes256-gcm', 'SSE-S3', or 'SSE-KMS'")

    secret_in = body.get("secret_access_key")
    if secret_in is None or secret_in == _MASK:
        secret_val = current.secret_access_key
    else:
        secret_val = str(secret_in).strip()

    enc_key_in = body.get("encryption_key_b64")
    if enc_key_in is None or enc_key_in == _MASK:
        enc_key_val = current.encryption_key_b64
    else:
        enc_key_val = str(enc_key_in).strip()

    cfg = S3ArchiveConfig(
        backend=backend,
        bucket=str(body.get("bucket", current.bucket) or "").strip(),
        prefix=str(body.get("prefix", current.prefix) or "deadfall/archives/").strip(),
        region=str(body.get("region", current.region) or "us-east-1").strip() or "us-east-1",
        endpoint_url=str(body.get("endpoint_url", current.endpoint_url) or "").strip(),
        access_key_id=str(body.get("access_key_id", current.access_key_id) or "").strip(),
        secret_access_key=secret_val,
        encryption_mode=enc_mode,
        encryption_key_b64=enc_key_val,
        kms_key_id=str(body.get("kms_key_id", current.kms_key_id) or "").strip(),
    )
    if cfg.backend == "s3":
        if not cfg.bucket or not cfg.access_key_id or not cfg.secret_access_key:
            raise ValueError("bucket, access_key_id, and secret_access_key are required for S3 backend")
        if cfg.encryption_mode == "aes256-gcm" and not cfg.encryption_key_b64:
            # Generate a strong 32-byte key automatically if none was provided yet.
            cfg.encryption_key_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    await set_setting(_STORAGE_SETTING_KEY, cfg.__dict__)
    return cfg


class S3ArchiveStore:
    def __init__(self, config: S3ArchiveConfig) -> None:
        self.config = config

    async def upload_file(self, local_path: str | Path, key: str) -> None:
        import httpx

        raw = Path(local_path).read_bytes()
        extra: dict[str, str] = {"content-type": "application/octet-stream"}
        if self.config.encryption_mode == "aes256-gcm":
            raw = encrypt_archive_bytes(raw, self.config.encryption_key_b64)
        elif self.config.encryption_mode == "SSE-S3":
            extra["x-amz-server-side-encryption"] = "AES256"
        elif self.config.encryption_mode == "SSE-KMS":
            extra["x-amz-server-side-encryption"] = "aws:kms"
            if self.config.kms_key_id:
                extra["x-amz-server-side-encryption-aws-kms-key-id"] = self.config.kms_key_id

        url = self.config.object_url(key)
        payload_hash = hashlib.sha256(raw).hexdigest()
        headers = sign_s3_request(
            method="PUT",
            url=url,
            region=self.config.region,
            access_key=self.config.access_key_id,
            secret_key=self.config.secret_access_key,
            payload_sha256=payload_hash,
            extra_headers=extra,
        )
        async with httpx.AsyncClient(timeout=120, trust_env=False) as client:
            resp = await client.put(url, content=raw, headers=headers)
            resp.raise_for_status()

    async def download_file(self, key: str, dest_path: str | Path, *, encryption_mode: str = "") -> Path:
        import httpx

        url = self.config.object_url(key)
        empty_hash = hashlib.sha256(b"").hexdigest()
        headers = sign_s3_request(
            method="GET",
            url=url,
            region=self.config.region,
            access_key=self.config.access_key_id,
            secret_key=self.config.secret_access_key,
            payload_sha256=empty_hash,
        )
        async with httpx.AsyncClient(timeout=120, trust_env=False) as client:
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            data = resp.content
        mode = encryption_mode or self.config.encryption_mode
        if mode == "aes256-gcm" or data.startswith(_ENC_MAGIC):
            data = decrypt_archive_bytes(data, self.config.encryption_key_b64)
        out = Path(dest_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        return out

    async def delete_object(self, key: str) -> None:
        import httpx

        url = self.config.object_url(key)
        empty_hash = hashlib.sha256(b"").hexdigest()
        headers = sign_s3_request(
            method="DELETE",
            url=url,
            region=self.config.region,
            access_key=self.config.access_key_id,
            secret_key=self.config.secret_access_key,
            payload_sha256=empty_hash,
        )
        async with httpx.AsyncClient(timeout=30, trust_env=False) as client:
            resp = await client.delete(url, headers=headers)
            if resp.status_code not in (200, 204, 404):
                resp.raise_for_status()
