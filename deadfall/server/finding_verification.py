"""Receipt verification against immutable bound response bodies."""

import zlib
from contextlib import AsyncExitStack

from deadfall.db.connection import pool
from deadfall.evidence.store import EvidenceStore

READ_CAP = 4 << 20
STATUSES = {"verified", "unverified", "blocked", "not_assessed", "false_positive"}
SCHEMA = {
    "poe_level": {
        "type": "integer",
        "minimum": 0,
        "maximum": 4,
        "description": "Proof-of-exploitation level; L3 or L4 required for verified.",
    },
    "evidence_quotes": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Exact quotes from bound proof/verification response bodies.",
    },
}


def validate(poe=0, quotes=()):
    if type(poe) is not int or not 0 <= poe <= 4:
        raise ValueError("invalid poe_level (want integer 0-4)")
    if not isinstance(quotes, (list, tuple)) or any(not isinstance(q, str) for q in quotes):
        raise ValueError("evidence_quotes must be an array of strings")


def normalize(text):
    return " ".join(text.split())


def decode_body(head, raw, limit=READ_CAP):
    codings = []
    for line in head.splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "content-encoding":
            codings += [c.strip().lower() for c in value.split(",") if c.strip().lower() not in ("", "identity")]
    if len(codings) > 1 or any(c not in ("gzip", "deflate") for c in codings):
        raise ValueError("unsupported content-encoding")
    if not codings or not raw:
        return raw[:limit], len(raw) > limit
    coding = codings[0]
    zlib_header = len(raw) >= 2 and raw[0] & 15 == 8 and raw[0] >> 4 <= 7 and int.from_bytes(raw[:2]) % 31 == 0
    window = 31 if coding == "gzip" else zlib.MAX_WBITS if zlib_header else -zlib.MAX_WBITS
    try:
        parts, length = [], 0
        while raw:
            decoder = zlib.decompressobj(window)
            output = decoder.decompress(raw, limit - length + 1)
            parts.append(output)
            length += len(output)
            if length > limit:
                return b"".join(parts)[:limit], True
            if not decoder.eof:
                raise ValueError("incomplete compressed body")
            # Iterate concatenated gzip members without recursive stack growth.
            raw = decoder.unused_data if coding == "gzip" else b""
        return b"".join(parts), False
    except zlib.error as exc:
        raise ValueError("invalid compressed body") from exc


async def assess(conn, finding_id, poe, quotes, store):
    try:
        async with AsyncExitStack() as stack:
            if hasattr(conn, "transaction"):
                # A failed PostgreSQL query aborts its transaction. Isolate this
                # optional assessment read so the report can still be retained.
                await stack.enter_async_context(conn.transaction())
            rows = await conn.fetch(
                "SELECT s.* FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id "
                "WHERE b.finding_id=$1 AND b.role IN ('proof','verification') ORDER BY b.position,b.id",
                finding_id,
            )
    except Exception as exc:
        return "not_assessed", "evidence binding lookup failed: " + str(exc)
    if not rows:
        return "unverified", "no proof traffic bound"
    if poe < 3:
        return "unverified", f"POE L{poe} below L3"
    if not quotes:
        return "unverified", "no evidence quotes provided"
    checked = [normalize(q) for q in quotes if len(normalize(q)) >= 8]
    if not checked:
        return "unverified", "evidence quote too short"
    bodies, truncated, nontext = [], False, False
    for row in rows:
        try:
            raw = await store.get_blob(row["resp_hash"], limit=READ_CAP + 1)
            if raw is None:
                raise ValueError("blob missing")
            raw_cut = len(raw) > READ_CAP
            decoded, cut = decode_body(row["resp_head"], raw[:READ_CAP])
            truncated |= raw_cut or cut
            # A read cap can split a UTF-8 sequence. Remove only an incomplete tail.
            if raw_cut or cut:
                import codecs

                text = codecs.getincrementaldecoder("utf-8")().decode(decoded, final=False)
            else:
                text = decoded.decode("utf-8")
            if "\0" in text:
                nontext = True
            else:
                bodies.append(normalize(text))
        except UnicodeError:
            nontext = True
        except (OSError, ValueError) as exc:
            return "not_assessed", "evidence body unreadable: " + str(exc)
    for quote in checked:
        if any(quote in body for body in bodies):
            continue
        if nontext:
            return "not_assessed", "non-text evidence"
        if truncated:
            return "not_assessed", "quote not found within read cap of bound evidence"
        return "unverified", "quote not found in bound evidence: " + quote[:60]
    return "verified", ""


async def save_report(ident, params, data_dir):
    from deadfall.db.lifecycle import lock_finding, evidence_version

    poe, quotes = params.get("poe_level", 0), params.get("evidence_quotes", [])
    validate(poe, quotes)
    async with pool().acquire() as conn, conn.transaction():
        row = await lock_finding(conn, ident)
        version = params.get("evidence_version")
        if version is None and row["evidence_version"]:
            raise ValueError("evidence_version required for a finding with captured evidence")
        if version is not None and evidence_version(version) != row["evidence_version"]:
            raise ValueError("evidence changed; read it before updating the report")
        # Hold the finding lock through assessment: bindings cannot change between
        # the version check and the verdict. A downgrade never discards the report.
        status, note = await assess(conn, ident, poe, quotes, EvidenceStore(data_dir))
        await conn.execute(
            "UPDATE findings SET report=$2,report_evidence_version=evidence_version,"
            "verification_status=$3,verification_note=$4,poe_level=$5 WHERE id=$1",
            ident,
            params["report"],
            status,
            note,
            poe,
        )
    return {"updated": True, "verification_status": status, "verification_note": note, "poe_level": poe}
