"""Offline integrity verifier for DEADFALL evidence ZIP archives (PARITY-019)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

MAX_ZIP_ENTRIES = 5000
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100

_CHUNK_SIZE = 65536
_EVIDENCE_MANIFEST_RE = re.compile(r"^evidence/([^/]+)/([^/]+)/manifest\.json$")


def _validate_member_name(name: str) -> str | None:
    """Return an error message if a ZIP member name poses traversal or path risks."""
    if not name:
        return "empty zip member name"
    if "\x00" in name:
        return f"zip member contains NUL byte: {name!r}"
    if "\\" in name:
        return f"zip member contains backslash: {name!r}"
    if name.startswith("/"):
        return f"zip member has absolute path: {name!r}"
    if len(name) >= 2 and name[1] == ":":
        return f"zip member has drive prefix: {name!r}"
    posix = PurePosixPath(name)
    if posix.is_absolute() or ".." in posix.parts or ".." in name.split("/"):
        return f"zip member contains path traversal: {name!r}"
    return None


def _check_info_bounds(info: zipfile.ZipInfo) -> str | None:
    """Validate declared size, symlink mode, and compression ratio on a ZipInfo."""
    mode = (info.external_attr >> 16) & 0o170000
    if mode and stat.S_ISLNK(mode):
        return f"symlink member not allowed: {info.filename}"
    if info.file_size < 0:
        return f"negative member size for {info.filename}"
    if info.file_size > MAX_MEMBER_BYTES:
        return f"member {info.filename} size {info.file_size} exceeds limit {MAX_MEMBER_BYTES}"
    if info.compress_size > 0 and info.file_size > 65536:
        ratio = info.file_size / max(1, info.compress_size)
        if ratio > MAX_COMPRESSION_RATIO:
            return (
                f"member {info.filename} compression ratio {ratio:.1f} "
                f"exceeds limit {MAX_COMPRESSION_RATIO}"
            )
    return None


def _read_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int,
    state: dict[str, int],
) -> bytes:
    """Read a ZIP member incrementally while enforcing member and cumulative byte caps."""
    if info.file_size > max_bytes:
        raise ValueError(f"member {info.filename} size {info.file_size} exceeds limit {max_bytes}")
    parts: list[bytes] = []
    member_total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(_CHUNK_SIZE)
            if not chunk:
                break
            member_total += len(chunk)
            if member_total > max_bytes:
                raise ValueError(f"member {info.filename} exceeded byte limit {max_bytes}")
            state["total_read"] += len(chunk)
            if state["total_read"] > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError(
                    f"archive uncompressed bytes exceeded limit {MAX_TOTAL_UNCOMPRESSED}"
                )
            parts.append(chunk)
    return b"".join(parts)


def _measure_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    state: dict[str, int],
) -> tuple[str, int]:
    """Stream a ZIP member to compute (sha256_hex, byte_length) under strict bounds."""
    if info.file_size > MAX_MEMBER_BYTES:
        raise ValueError(
            f"member {info.filename} size {info.file_size} exceeds limit {MAX_MEMBER_BYTES}"
        )
    digest = hashlib.sha256()
    member_total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(_CHUNK_SIZE)
            if not chunk:
                break
            member_total += len(chunk)
            if member_total > MAX_MEMBER_BYTES:
                raise ValueError(f"member {info.filename} exceeded byte limit {MAX_MEMBER_BYTES}")
            state["total_read"] += len(chunk)
            if state["total_read"] > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError(
                    f"archive uncompressed bytes exceeded limit {MAX_TOTAL_UNCOMPRESSED}"
                )
            digest.update(chunk)
    return digest.hexdigest(), member_total


def _parse_json_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    state: dict[str, int],
    cache: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    if info.filename in cache:
        return cache[info.filename]
    raw = _read_member_bounded(zf, info, max_bytes=MAX_JSON_BYTES, state=state)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{info.filename} must be a JSON object")
    cache[info.filename] = data
    return data


def _verify_root_manifest(
    zf: zipfile.ZipFile,
    by_name: dict[str, zipfile.ZipInfo],
    *,
    state: dict[str, int],
    json_cache: dict[str, dict[str, Any]],
    checked_findings: set[str],
    errors: list[str],
) -> None:
    try:
        root = _parse_json_member(zf, by_name["manifest.json"], state=state, cache=json_cache)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError, zipfile.BadZipFile, zlib.error) as exc:
        errors.append(f"invalid root manifest.json: {exc}")
        return

    if root.get("format_version") != 1:
        errors.append(f"unsupported root manifest format_version: {root.get('format_version')!r}")

    findings = root.get("findings")
    if not isinstance(findings, list):
        errors.append("root manifest.json 'findings' must be a list")
        return

    for idx, entry in enumerate(findings):
        if not isinstance(entry, dict):
            errors.append(f"root manifest findings[{idx}] must be an object")
            continue
        fid = str(entry.get("id") if entry.get("id") is not None else f"idx:{idx}")
        checked_findings.add(fid)

        md_path = entry.get("markdown_path")
        if not isinstance(md_path, str) or not md_path:
            errors.append(f"finding {fid}: missing markdown_path in manifest.json")
        else:
            path_err = _validate_member_name(md_path)
            if path_err:
                errors.append(f"finding {fid}: {path_err}")
            elif md_path not in by_name:
                errors.append(f"finding {fid}: missing markdown file {md_path}")
            else:
                try:
                    actual_md_hash, _ = _measure_member_bounded(zf, by_name[md_path], state=state)
                    expected_md_hash = entry.get("markdown_sha256")
                    if not isinstance(expected_md_hash, str) or not expected_md_hash:
                        errors.append(f"finding {fid}: missing markdown_sha256 in manifest.json")
                    elif actual_md_hash != expected_md_hash:
                        errors.append(
                            f"finding {fid}: markdown sha256 mismatch for {md_path} "
                            f"(expected {expected_md_hash}, got {actual_md_hash})"
                        )
                except (ValueError, zipfile.BadZipFile, zlib.error) as exc:
                    errors.append(f"finding {fid}: failed reading {md_path}: {exc}")

        bindings = entry.get("bindings", [])
        if not isinstance(bindings, list):
            errors.append(f"finding {fid}: manifest bindings must be a list")
            continue
        for b_idx, b_entry in enumerate(bindings):
            if not isinstance(b_entry, dict):
                errors.append(f"finding {fid}: binding[{b_idx}] must be an object")
                continue
            mpath = b_entry.get("manifest_path")
            if not isinstance(mpath, str) or not mpath:
                errors.append(f"finding {fid}: binding[{b_idx}] missing manifest_path")
                continue
            path_err = _validate_member_name(mpath)
            if path_err:
                errors.append(f"finding {fid}: {path_err}")
                continue
            if mpath not in by_name:
                errors.append(f"finding {fid}: missing binding manifest {mpath}")
                continue
            try:
                b_manifest = _parse_json_member(zf, by_name[mpath], state=state, cache=json_cache)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError, zipfile.BadZipFile, zlib.error) as exc:
                errors.append(f"finding {fid}: invalid binding manifest {mpath}: {exc}")
                continue
            for key in ("req_hash", "resp_hash", "req_len", "resp_len"):
                if key in b_entry and b_entry[key] is not None and b_manifest.get(key) != b_entry[key]:
                    errors.append(
                        f"finding {fid}: root manifest {key} mismatch against {mpath} "
                        f"(root={b_entry[key]!r}, binding={b_manifest.get(key)!r})"
                    )


def _verify_binding_manifest(
    zf: zipfile.ZipFile,
    by_name: dict[str, zipfile.ZipInfo],
    manifest_path: str,
    fid: str,
    bid: str,
    *,
    state: dict[str, int],
    json_cache: dict[str, dict[str, Any]],
    errors: list[str],
) -> bool:
    try:
        b_manifest = _parse_json_member(zf, by_name[manifest_path], state=state, cache=json_cache)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError, zipfile.BadZipFile, zlib.error) as exc:
        errors.append(f"invalid binding manifest {manifest_path}: {exc}")
        return False

    base = f"evidence/{fid}/{bid}/"
    for side, label in (("req", "request"), ("resp", "response")):
        bin_path = base + label + ".bin"
        if bin_path not in by_name:
            errors.append(f"missing {bin_path} for {manifest_path}")
            continue
        try:
            actual_hash, actual_len = _measure_member_bounded(zf, by_name[bin_path], state=state)
        except (ValueError, zipfile.BadZipFile, zlib.error) as exc:
            errors.append(f"failed reading {bin_path}: {exc}")
            continue

        expected_hash = b_manifest.get(f"{side}_hash")
        if isinstance(expected_hash, str) and expected_hash:
            if actual_hash != expected_hash:
                errors.append(
                    f"{bin_path} sha256 mismatch (expected {expected_hash}, got {actual_hash})"
                )

        expected_len = b_manifest.get(f"{side}_len")
        if expected_len is not None:
            if isinstance(expected_len, bool) or not isinstance(expected_len, int):
                errors.append(f"{manifest_path} has invalid {side}_len: {expected_len!r}")
            elif actual_len != expected_len:
                errors.append(
                    f"{bin_path} length mismatch (expected {expected_len}, got {actual_len})"
                )
    return True


def verify_evidence_archive(archive_path: str | Path) -> dict[str, Any]:
    """Verify structure, compression bounds, CRC integrity, and SHA-256 hashes of an evidence ZIP."""
    path = Path(archive_path)
    errors: list[str] = []
    warnings: list[str] = []
    checked_findings: set[str] = set()
    bindings_checked = 0

    def _result() -> dict[str, Any]:
        return {
            "ok": len(errors) == 0,
            "archive": str(path),
            "findings_checked": len(checked_findings),
            "bindings_checked": bindings_checked,
            "errors": errors,
            "warnings": warnings,
        }

    if not path.exists():
        errors.append(f"archive does not exist: {path}")
        return _result()
    if not path.is_file():
        errors.append(f"archive path is not a file: {path}")
        return _result()

    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                errors.append(f"zip entry count {len(infos)} exceeds limit {MAX_ZIP_ENTRIES}")
                return _result()

            by_name: dict[str, zipfile.ZipInfo] = {}
            declared_total = 0
            for info in infos:
                name_err = _validate_member_name(info.filename)
                if name_err:
                    errors.append(name_err)
                if info.filename in by_name:
                    errors.append(f"duplicate zip member: {info.filename}")
                else:
                    by_name[info.filename] = info
                bound_err = _check_info_bounds(info)
                if bound_err:
                    errors.append(bound_err)
                declared_total += max(0, info.file_size)

            if declared_total > MAX_TOTAL_UNCOMPRESSED:
                errors.append(
                    f"archive declared uncompressed size {declared_total} exceeds limit {MAX_TOTAL_UNCOMPRESSED}"
                )
            if errors:
                return _result()

            try:
                crc_state = {"total_read": 0}
                for info in infos:
                    if not info.is_dir():
                        _measure_member_bounded(zf, info, state=crc_state)
            except (ValueError, zipfile.BadZipFile, RuntimeError, zlib.error, EOFError) as exc:
                errors.append(f"archive integrity check failed: {exc}")
                return _result()

            state = {"total_read": 0}
            json_cache: dict[str, dict[str, Any]] = {}

            if "manifest.json" in by_name:
                _verify_root_manifest(
                    zf,
                    by_name,
                    state=state,
                    json_cache=json_cache,
                    checked_findings=checked_findings,
                    errors=errors,
                )
            else:
                warnings.append("root manifest.json not present; verifying legacy evidence layout")

            for name in sorted(by_name):
                match = _EVIDENCE_MANIFEST_RE.fullmatch(name)
                if not match:
                    continue
                fid, bid = match.group(1), match.group(2)
                checked_findings.add(fid)
                if _verify_binding_manifest(
                    zf,
                    by_name,
                    name,
                    fid,
                    bid,
                    state=state,
                    json_cache=json_cache,
                    errors=errors,
                ):
                    bindings_checked += 1

            if "manifest.json" not in by_name and not checked_findings:
                md_files = [n for n in by_name if "/" not in n and n.endswith(".md")]
                if md_files:
                    for md_name in md_files:
                        checked_findings.add(md_name.split("-", 1)[0])
                else:
                    warnings.append("archive contains no manifest.json or evidence entries")
    except (zipfile.BadZipFile, OSError, EOFError, zlib.error) as exc:
        errors.append(f"invalid zip archive: {exc}")

    return _result()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="deadfall verify-evidence",
        description="Verify the integrity of a DEADFALL evidence ZIP archive.",
    )
    parser.add_argument("archive", help="Path to the evidence ZIP archive")
    parser.add_argument("--json", action="store_true", help="Output verification result as JSON")
    args = parser.parse_args(argv)

    report = verify_evidence_archive(args.archive)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "OK" if report["ok"] else "FAILED"
        print(f"Status: {status}")
        print(f"Archive: {report['archive']}")
        print(f"Findings checked: {report['findings_checked']}")
        print(f"Bindings checked: {report['bindings_checked']}")
        for warning in report["warnings"]:
            print(f"Warning: {warning}")
        for error in report["errors"]:
            print(f"Error: {error}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
