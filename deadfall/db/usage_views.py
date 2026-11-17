"""Metering views include cold task summaries without loading archive files."""

from deadfall.db.connection import pool
from deadfall.db.records import decoded

TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")


def priced_input(row):
    """Old archives preserve their historical pricing; never guess their provider."""
    if row.get("priced_input_tokens") is not None:
        return row["priced_input_tokens"]
    read = row.get("cache_read_tokens", row.get("cache_read", 0)) or 0
    write = row.get("cache_write_tokens", row.get("cache_write", 0)) or 0
    return max(0, (row.get("input_tokens") or 0) - read - (
        write if row.get("usage_semantics") == "normalized_v1" else 0))


def merge(rows, cold, keys, counters=TOKEN_FIELDS):
    buckets = {tuple(r[k] for k in keys): dict(r) for r in rows}
    for row in cold:
        key = tuple(row[k] for k in keys)
        target = buckets.setdefault(key, {k: row[k] for k in keys})
        for field in counters:
            target[field] = (target.get(field) or 0) + (row.get(field) or 0)
    return list(buckets.values())


async def archived_buckets(key):
    rows = await pool().fetch(
        """SELECT a.aggregate_stats FROM task_archives a JOIN tasks t ON t.id=a.task_id
        WHERE t.archived_at IS NOT NULL"""
    )
    return [bucket for row in rows for bucket in decoded(row)["aggregate_stats"].get(key, [])]


def summarize_ledger(rows, keys):
    buckets = {}
    for row in rows:
        values = tuple(row[k] for k in keys)
        bucket = buckets.setdefault(
            values, {**dict(zip(keys, values)), "calls": 0, "tasks": 1,
                     "priced_input_tokens": 0, **dict.fromkeys(TOKEN_FIELDS, 0)}
        )
        bucket["calls"] += 1
        bucket["priced_input_tokens"] += priced_input(row)
        for output, field in zip(TOKEN_FIELDS, ("input_tokens", "output_tokens", "cache_read", "cache_write")):
            bucket[output] += row.get(field) or 0
    return list(buckets.values())
